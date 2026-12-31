'use strict';
'require view';
'require dom';
'require ui';
'require rpc';
'require cortex.set as set';

/*
 * Admins: administrator accounts, roles, and active LuCI/rpcd sessions.
 * Licensed to the public under the Apache License 2.0.
 */

const callList = rpc.declare({ object: 'easywrt.admins', method: 'list', reject: true });
const callCreate = rpc.declare({ object: 'easywrt.admins', method: 'create', reject: true,
	params: [ 'username', 'password', 'role', 'display_name', 'current_password' ] });
const callUpdate = rpc.declare({ object: 'easywrt.admins', method: 'update', reject: true,
	params: [ 'username', 'role', 'display_name', 'disabled', 'current_password' ] });
const callResetPassword = rpc.declare({ object: 'easywrt.admins', method: 'reset_password', reject: true,
	params: [ 'username', 'new_password', 'current_password' ] });
const callDelete = rpc.declare({ object: 'easywrt.admins', method: 'delete', reject: true,
	params: [ 'username', 'current_password' ] });
const callSessions = rpc.declare({ object: 'easywrt.admins', method: 'sessions', reject: true });
const callRevokeSession = rpc.declare({ object: 'easywrt.admins', method: 'revoke_session', reject: true,
	params: [ 'session_ref', 'allow_current' ] });
const callRevokeOther = rpc.declare({ object: 'easywrt.admins', method: 'revoke_other_sessions', reject: true });
const callSetTimeout = rpc.declare({ object: 'easywrt.admins', method: 'set_timeout', reject: true,
	params: [ 'timeout' ] });

const MIN_PASSWORD_LEN = 8;
const MAX_PASSWORD_LEN = 128;
const MIN_TIMEOUT_MIN = 5;
const MAX_TIMEOUT_MIN = 1440;
const USERNAME_RE = /^[a-z][a-z0-9_-]{1,31}$/;

const TABS = [
	{ id: 'accounts', label: _('Accounts') },
	{ id: 'sessions', label: _('Sessions') }
];

const ROLES = [
	{
		id: 'admin',
		label: _('Administrator'),
		chip: 'u-chip info',
		desc: _('Full access to router settings, backups, updates, and accounts.')
	},
	{
		id: 'network_admin',
		label: _('Network Admin'),
		chip: 'u-chip ok',
		desc: _('Manage networks, Wi-Fi, firewall, and VPN. No system backups, updates, or accounts.')
	},
	{
		id: 'viewer',
		label: _('Viewer'),
		chip: 'u-chip off',
		desc: _('Read-only access to status, clients, and timeline. Can change own password.')
	}
];

const ROLE_RANK = { viewer: 1, network_admin: 2, admin: 3 };

const ERRORS = {
	invalid_password: _('Current password is incorrect.'),
	rate_limited: _('Too many wrong password attempts. Wait 30 seconds and try again.'),
	invalid_username: _('Use 2–32 lowercase letters, digits, hyphens, or underscores, starting with a letter.'),
	reserved_username: _('That username is reserved by the system.'),
	user_exists: _('An account with that username already exists.'),
	password_too_short: _('Password must be at least 8 characters.'),
	password_too_long: _('Password must be 128 characters or fewer.'),
	invalid_role: _('Select a valid role.'),
	root_immutable: _('The root account cannot be deleted, disabled, or demoted.'),
	cannot_delete_self: _('You cannot delete your own account.'),
	cannot_disable_self: _('You cannot disable your own account.'),
	cannot_demote_self: _('You cannot change your own role.'),
	last_admin: _('At least one active Administrator must remain.'),
	forbidden_root_reset: _('Only root can reset the root password.'),
	password_reset_required: _('Reset this account’s password before enabling it.'),
	not_found: _('The account or session was not found.'),
	cannot_revoke_current: _('Use Log out in the user menu to end your current session.'),
	invalid_timeout: _('Enter a timeout between 5 and 1440 minutes.'),
	session_list_failed: _('The change was saved, but the router could not check active sessions. Some sessions may still be signed in.'),
	session_destroy_failed: _('The change was saved, but some sessions could not be signed out and may still be signed in.'),
	request_failed: _('The router did not answer. Try again.'),
	unauthenticated: _('Session expired. Sign in again.'),
	forbidden: _('Administrator access is required.')
};

const SCOPED_CSS = `
.ew-adm { max-width: 960px; margin: 0 auto; padding: 8px 16px 24px; }
.ew-adm-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
.ew-adm-head h1 { margin: 0; color: var(--u-t1); font-size: 20px; font-weight: 600; line-height: 28px; }
.ew-adm-tabs { margin-bottom: 16px; }
.ew-adm .u-sbox { margin-inline: 0; }
.ew-adm .u-stbl td { height: 48px; vertical-align: middle; }
.ew-adm .u-stbl th:last-child, .ew-adm .u-stbl td.ew-adm-act { text-align: right; }
.ew-adm-user { display: inline-flex; align-items: center; gap: 6px; }
.ew-adm-user strong { color: var(--u-t1); font-weight: 500; }
.ew-adm-num { font-variant-numeric: tabular-nums; }
.ew-adm-act .u-slinks { margin: 0; justify-content: flex-end; gap: 0; }
.ew-adm-act .u-link:disabled { color: var(--u-t4); cursor: not-allowed; }
.ew-adm-timeout { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.ew-adm-timeout input[type="number"] { width: 96px; height: 32px; }
.ew-adm-timeout-unit { color: var(--u-t2); font-size: 13px; }
.ew-adm-timeout-msg { font-size: 12px; color: var(--u-t3); }
.ew-adm-timeout-msg.u-ok { color: var(--u-green); }
.ew-adm-timeout-msg.u-bad { color: var(--u-red); }
.ew-adm-role-desc, .ew-adm-note { margin: 2px 0 0; color: var(--u-t3); font-size: 12px; line-height: 17px; }
.ew-adm-static { color: var(--u-t1); font-size: 13px; font-weight: 500; }
.ew-adm-check { display: inline-flex; align-items: center; gap: 8px; min-height: 28px; color: var(--u-t1); font-size: 13px; cursor: pointer; }
.ew-adm-check.dis { color: var(--u-t3); cursor: default; }
.ew-adm-confirm { margin: 0; color: var(--u-t2); font-size: 13px; line-height: 20px; }
.ew-adm-status { margin-bottom: 12px; font-size: 13px; color: var(--u-red); }
.ew-adm-status:empty { display: none; }
`;

function injectStyles() {
	if (typeof document == 'undefined' || !document.head || document.getElementById('ew-admins-css'))
		return;
	const el = document.createElement('style');
	el.id = 'ew-admins-css';
	el.textContent = SCOPED_CSS;
	document.head.appendChild(el);
}

function roleInfo(role) {
	return ROLES.find((r) => r.id == role) || { id: role, label: role || '-', chip: 'u-chip off', desc: '' };
}

function roleBadge(role, fallbackLabel) {
	const info = roleInfo(role);
	return E('span', { 'class': info.chip }, [ info.label || fallbackLabel || role ]);
}

function errorText(res, fallback) {
	if (res && typeof res.error == 'string' && ERRORS[res.error])
		return ERRORS[res.error];
	return fallback || _('The request could not be completed.');
}

function fmtRemaining(sec) {
	const n = Number(sec);
	if (!Number.isFinite(n) || n <= 0)
		return _('Expired');
	const total = Math.floor(n);
	if (total < 60)
		return _('%ds').format(total);
	if (total < 3600) {
		const m = Math.floor(total / 60);
		const s = total % 60;
		return s ? _('%dm %ds').format(m, s) : _('%dm').format(m);
	}
	const h = Math.floor(total / 3600);
	const m = Math.floor((total % 3600) / 60);
	return _('%dh %02dm').format(h, m);
}

function readErrorText(res, fallback) {
	if (res && (res.error == 'session_list_failed' || res.error == 'session_destroy_failed'))
		return fallback;
	return errorText(res, fallback);
}

function isPartialSessionError(res) {
	return !!(res && (res.error == 'session_list_failed' || res.error == 'session_destroy_failed'));
}

function stepUpErrorText(res, fallback, isRoot) {
	let text = errorText(res, fallback);
	if (isRoot && res?.error == 'invalid_password')
		text += ' ' + _('If root has no password yet, set one first under System.');
	return text;
}

function clearPasswordFields(scope, currentOnly) {
	if (!scope || typeof scope.querySelectorAll != 'function')
		return;
	const selector = currentOnly ? 'input[name="current_password"]' : 'input[type="password"]';
	scope.querySelectorAll(selector).forEach((el) => { el.value = ''; });
}

function applyStepUpError(setErr, res, fallback, isRoot, form) {
	if (res?.error == 'invalid_password')
		clearPasswordFields(form, true);
	setErr(stepUpErrorText(res, fallback, isRoot));
}

function sessionErrorText(res, signOut) {
	if (signOut) {
		if (res?.error == 'session_destroy_failed')
			return _('Some sessions could not be signed out.');
		return _('The router could not check active sessions, so some sessions may not have been signed out.');
	}
	if (res?.saved === true)
		return errorText(res);
	return _('The router could not check active sessions. Nothing was changed.');
}

function readTabHash() {
	const raw = (typeof window != 'undefined' && window.location?.hash || '').replace(/^#/, '');
	return TABS.some((t) => t.id == raw) ? raw : TABS[0].id;
}

function encodeURIComponentBytes(s) {
	return encodeURIComponent(s).replace(/%[0-9A-F]{2}|./g, 'x').length;
}

function passwordBytes(s) {
	return typeof TextEncoder == 'function'
		? new TextEncoder().encode(s).length
		: encodeURIComponentBytes(s);
}

function readFailure() {
	return { ok: false, error: 'request_failed' };
}

function loadErrorBox(message, onRetry) {
	return E('div', { 'class': 'u-sinfo warn', 'role': 'alert' }, [
		E('span', {}, [ message ]),
		E('button', { 'type': 'button', 'class': 'u-link', 'data-action': 'retry', 'click': onRetry }, [ _('Retry') ])
	]);
}

let fieldSeq = 0;
function fieldId(prefix) {
	return `ew-adm-${prefix}-${++fieldSeq}`;
}

let dialogSeq = 0;
function showOwnedModal(title, content) {
	const seq = ++dialogSeq;
	const nodes = Array.isArray(content) ? content : [ content ];
	const form = nodes.find((n) => n && n.tagName == 'FORM') || nodes[0] || null;
	ui.showModal(title, content);
	const current = () => seq === dialogSeq && !!form && form.isConnected === true;
	return {
		current: current,
		close: () => {
			if (!current())
				return;
			dialogSeq++;
			clearPasswordFields(form);
			ui.hideModal?.();
		}
	};
}

return view.extend({
	load() {
		const list = Promise.resolve().then(() => callList()).catch(() => readFailure());
		const sessions = Promise.resolve().then(() => callSessions()).catch(() => readFailure());
		const writable = typeof set.canWrite == 'function'
			? Promise.resolve().then(() => set.canWrite([ 'admin', 'admins' ])).then((v) => v === true).catch(() => false)
			: Promise.resolve(false);
		return Promise.all([ set.useStyles(), list, sessions, writable ]);
	},

	applyReads(listRes, sessionsRes) {
		if (listRes?.ok === true) {
			this.accounts = Array.isArray(listRes.accounts) ? listRes.accounts : [];
			this.accountsError = null;
			this.currentUser = typeof listRes.current_user == 'string' ? listRes.current_user : '';
			if (Number(listRes.session_timeout))
				this.sessionTimeout = Number(listRes.session_timeout);
		} else {
			this.accounts = null;
			this.accountsError = readErrorText(listRes, _('Could not load administrator accounts.'));
		}
		if (sessionsRes?.ok === true) {
			this.sessions = Array.isArray(sessionsRes.sessions) ? sessionsRes.sessions : [];
			this.sessionsError = null;
			if (Number(sessionsRes.session_timeout))
				this.sessionTimeout = Number(sessionsRes.session_timeout);
		} else {
			this.sessions = null;
			this.sessionsError = readErrorText(sessionsRes, _('Could not load active sessions.'));
		}
	},

	render([ , listRes, sessionsRes, writable ]) {
		injectStyles();
		this.writable = writable === true;
		this.tab = readTabHash();
		this.sessionTimeout = 3600;
		this.refreshSeq = 0;
		this.applyReads(listRes, sessionsRes);

		this.root = E('div', { 'class': 'u-set ew-adm' });
		this.headAction = E('div', {});
		this.tabBar = E('div', { 'class': 'u-cap u-stabs ew-adm-tabs', 'role': 'tablist', 'aria-label': _('Admin sections') });
		this.banner = E('div', { 'class': 'ew-adm-status', 'role': 'alert' });
		this.panel = E('div', {});

		this.root.appendChild(E('div', { 'class': 'ew-adm-head' }, [
			E('h1', {}, [ _('Admins') ]),
			this.headAction
		]));

		if (!this.writable && typeof set.readOnlyNote == 'function')
			this.root.appendChild(set.readOnlyNote());

		this.pageStatus = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status', 'data-page-status': '1' });
		this.root.appendChild(this.tabBar);
		this.root.appendChild(this.banner);
		this.root.appendChild(this.pageStatus);
		this.root.appendChild(this.panel);

		this.draw();
		return this.root;
	},

	setTab(id) {
		if (!TABS.some((t) => t.id == id) || this.tab == id)
			return;
		this.tab = id;
		dom.content(this.banner, '');
		try {
			if (typeof window != 'undefined' && window.history?.replaceState)
				window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}#${id}`);
		} catch (e) {}
		this.draw();
		const selected = this.tabBar.querySelector(`[data-tab="${id}"]`);
		if (selected && typeof selected.focus == 'function')
			selected.focus();
	},

	async refresh() {
		const seq = this.refreshSeq = (this.refreshSeq || 0) + 1;
		if (this.pageStatus) this.pageStatus.textContent = _('Loading…');
		const [ listRes, sessionsRes ] = await Promise.all([
			Promise.resolve().then(() => callList()).catch(() => readFailure()),
			Promise.resolve().then(() => callSessions()).catch(() => readFailure())
		]);
		if (seq !== this.refreshSeq)
			return;
		if (this.pageStatus) this.pageStatus.textContent = '';
		this.applyReads(listRes, sessionsRes);
		this.draw();
	},

	draw() {
		dom.content(this.tabBar, TABS.map((t) => E('button', {
			'type': 'button',
			'role': 'tab',
			'class': this.tab == t.id ? 'active' : null,
			'aria-selected': String(this.tab == t.id),
			'data-tab': t.id,
			'click': () => this.setTab(t.id)
		}, [ t.label ])));

		this.drawHeadAction();
		dom.content(this.panel, this.renderTab(this.tab));
	},

	drawHeadAction() {
		if (!this.writable) {
			dom.content(this.headAction, '');
			return;
		}
		if (this.tab == 'accounts') {
			if (this.accountsError) {
				dom.content(this.headAction, '');
				return;
			}
			dom.content(this.headAction, E('button', {
				'type': 'button',
				'class': 'btn cbi-button-positive important',
				'data-action': 'add-admin',
				'click': () => this.openCreateModal()
			}, [ _('Add administrator') ]));
			return;
		}
		if (this.tab == 'sessions') {
			if (this.sessionsError) {
				dom.content(this.headAction, '');
				return;
			}
			const otherCount = (this.sessions || []).filter((s) => !s.is_current).length;
			const btn = E('button', {
				'type': 'button',
				'class': 'btn',
				'data-action': 'revoke-others',
				'disabled': otherCount == 0 ? '' : null,
				'click': () => this.revokeOtherSessions(btn)
			}, [ _('Sign out other sessions') ]);
			dom.content(this.headAction, btn);
			return;
		}
		dom.content(this.headAction, '');
	},

	renderTab(tabId) {
		if (tabId == 'sessions')
			return this.renderSessionsTab();
		return this.renderAccountsTab();
	},

	guardReasons(acc) {
		const isLastActiveAdmin = acc.last_admin === true;

		const roleLock = acc.is_root
			? _('The root account always has the Administrator role.')
			: acc.is_current
				? _('You cannot change your own role.')
				: isLastActiveAdmin
					? _('At least one active Administrator is required.')
					: null;

		const disableLock = acc.is_root
			? _('The root account cannot be disabled.')
			: acc.is_current
				? _('You cannot disable your own account.')
				: (!acc.disabled && isLastActiveAdmin)
					? _('At least one active Administrator is required.')
					: null;

		const deleteLock = acc.is_root
			? _('The root account cannot be deleted.')
			: acc.is_current
				? _('You cannot delete your own account.')
				: isLastActiveAdmin
					? _('Cannot delete the last active Administrator.')
					: null;

		const resetLock = (acc.is_root && this.currentUser != 'root')
			? _('Only root can reset the root password.')
			: null;

		return { isLastActiveAdmin, roleLock, disableLock, deleteLock, resetLock };
	},

	renderAccountsTab() {
		if (this.accountsError)
			return set.box(null, null, [ loadErrorBox(this.accountsError, () => this.refresh()) ]);
		const cols = [
			[ _('Account'), (a) => E('div', { 'class': 'u-two' }, [
				E('span', { 'class': 'ew-adm-user' }, [
					E('strong', {}, [ a.username ]),
					a.is_current ? E('span', { 'class': 'u-chip off' }, [ _('You') ]) : ''
				]),
				a.display_name ? E('small', {}, [ a.display_name ]) : ''
			]) ],
			[ _('Role'), (a) => roleBadge(a.role, a.role_label) ],
			[ _('Status'), (a) => set.status(!a.disabled, a.disabled ? _('Disabled') : _('Active')) ],
			[ _('Sessions'), (a) => E('span', { 'class': 'ew-adm-num' }, [ String(a.active_sessions || 0) ]) ]
		];

		if (this.writable) {
			cols.push([ _('Actions'), (a) => {
				const g = this.guardReasons(a);
				const editBtn = E('button', {
					'type': 'button', 'class': 'u-link', 'data-action': 'edit', 'data-user': a.username,
					'click': () => this.openEditModal(a)
				}, [ _('Edit') ]);
				const resetBtn = E('button', {
					'type': 'button', 'class': 'u-link', 'data-action': 'reset-password', 'data-user': a.username,
					'disabled': g.resetLock ? '' : null, 'title': g.resetLock || null,
					'click': () => this.openResetPasswordModal(a)
				}, [ _('Reset password') ]);
				const toggleBtn = E('button', {
					'type': 'button', 'class': 'u-link', 'data-action': 'toggle-status', 'data-user': a.username,
					'disabled': (!a.disabled && g.disableLock) ? '' : null,
					'title': (!a.disabled && g.disableLock) ? g.disableLock : null,
					'click': () => this.openToggleStatusModal(a)
				}, [ a.disabled ? _('Enable') : _('Disable') ]);
				const delBtn = E('button', {
					'type': 'button', 'class': 'u-link u-bad', 'data-action': 'delete', 'data-user': a.username,
					'disabled': g.deleteLock ? '' : null, 'title': g.deleteLock || null,
					'click': () => this.openDeleteModal(a)
				}, [ _('Delete') ]);

				return E('div', { 'class': 'u-slinks' }, [ editBtn, resetBtn, toggleBtn, delBtn ]);
			}, 'ew-adm-act' ]);
		}

		return set.box(null, null, [
			set.table(cols, this.accounts, null, _('No administrator accounts found.'))
		]);
	},

	renderSessionsTab() {
		if (this.sessionsError)
			return set.box(null, null, [ loadErrorBox(this.sessionsError, () => this.refresh()) ]);
		const cols = [
			[ _('Account'), (s) => E('span', { 'class': 'ew-adm-user' }, [
				E('strong', {}, [ s.username ]),
				s.is_current ? E('span', { 'class': 'u-chip' }, [ _('Current session') ]) : ''
			]) ],
			[ _('Role'), (s) => roleBadge(s.role, s.role_label) ],
			[ _('Remaining'), (s) => E('span', { 'class': 'ew-adm-num' }, [ fmtRemaining(s.expires) ]) ]
		];

		if (this.writable) {
			cols.push([ _('Actions'), (s) => {
				const btn = E('button', {
					'type': 'button',
					'class': 'u-link u-bad',
					'data-action': 'revoke-session',
					'data-user': s.username,
					'disabled': s.is_current ? '' : null,
					'title': s.is_current ? _('Current session') : null,
					'click': () => this.revokeSingleSession(s, btn)
				}, [ _('Sign out') ]);
				return E('div', { 'class': 'u-slinks' }, [ btn ]);
			}, 'ew-adm-act' ]);
		}

		const sessionsBox = set.box(null, null, [
			set.table(cols, this.sessions || [], null, _('No active sessions.'))
		]);

		const mins = Math.max(MIN_TIMEOUT_MIN, Math.min(MAX_TIMEOUT_MIN, Math.round(this.sessionTimeout / 60)));
		const timeoutInput = E('input', {
			'type': 'number',
			'name': 'timeout_minutes',
			'aria-label': _('Session timeout in minutes'),
			'min': String(MIN_TIMEOUT_MIN),
			'max': String(MAX_TIMEOUT_MIN),
			'step': '1',
			'value': String(mins),
			'disabled': this.writable ? null : ''
		});
		const timeoutMsg = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status' });
		const saveBtn = E('button', {
			'type': 'submit',
			'class': 'btn cbi-button-action',
			'data-action': 'save-timeout'
		}, [ _('Save') ]);

		const timeoutForm = E('form', {
			'class': 'ew-adm-timeout',
			'submit': (ev) => {
				ev.preventDefault();
				if (!this.writable || saveBtn.disabled) return;
				const raw = String(timeoutInput.value || '').trim();
				if (!/^\d+$/.test(raw)) {
					timeoutMsg.className = 'ew-adm-timeout-msg u-bad';
					timeoutMsg.textContent = ERRORS.invalid_timeout;
					return;
				}
				const m = Number(raw);
				if (m < MIN_TIMEOUT_MIN || m > MAX_TIMEOUT_MIN) {
					timeoutMsg.className = 'ew-adm-timeout-msg u-bad';
					timeoutMsg.textContent = ERRORS.invalid_timeout;
					return;
				}
				timeoutMsg.className = 'ew-adm-timeout-msg';
				timeoutMsg.textContent = _('Saving…');
				saveBtn.disabled = true;
				Promise.resolve().then(() => callSetTimeout(m * 60)).then((res) => {
					saveBtn.disabled = false;
					if (res?.ok) {
						this.sessionTimeout = Number(res.timeout) || (m * 60);
						timeoutMsg.className = 'ew-adm-timeout-msg u-ok';
						timeoutMsg.textContent = _('Saved.');
						return;
					}
					timeoutMsg.className = 'ew-adm-timeout-msg u-bad';
					timeoutMsg.textContent = errorText(res);
				}).catch(() => {
					saveBtn.disabled = false;
					timeoutMsg.className = 'ew-adm-timeout-msg u-bad';
					timeoutMsg.textContent = _('Could not update session timeout.');
				});
			}
		}, [
			timeoutInput,
			E('span', { 'class': 'ew-adm-timeout-unit' }, [ _('minutes (5–1440)') ]),
			this.writable ? saveBtn : '',
			timeoutMsg
		]);

		const timeoutBox = set.box(_('Session timeout'), null, [ timeoutForm ]);

		return E('div', {}, [ sessionsBox, timeoutBox ]);
	},

	revokeSingleSession(sess, btn) {
		if (!this.writable || !sess || sess.is_current)
			return;
		dom.content(this.banner, '');
		if (this.pageStatus) this.pageStatus.textContent = _('Saving…');
		if (btn) btn.disabled = true;
		return Promise.resolve().then(() => callRevokeSession(sess.session_ref, false)).then((res) => {
			if (this.pageStatus) this.pageStatus.textContent = '';
			if (res?.ok) {
				this.notify(_('Session signed out.'));
				return this.refresh();
			}
			if (isPartialSessionError(res)) {
				this.showBanner(sessionErrorText(res, true));
				return this.refresh();
			}
			if (btn) btn.disabled = false;
			this.showBanner(errorText(res));
		}).catch(() => {
			if (this.pageStatus) this.pageStatus.textContent = '';
			if (btn) btn.disabled = false;
			dom.content(this.banner, _('Could not sign out session.'));
		});
	},

	revokeOtherSessions(btn) {
		if (!this.writable)
			return;
		dom.content(this.banner, '');
		if (this.pageStatus) this.pageStatus.textContent = _('Saving…');
		if (btn) btn.disabled = true;
		return Promise.resolve().then(() => callRevokeOther()).then((res) => {
			if (this.pageStatus) this.pageStatus.textContent = '';
			if (res?.ok) {
				const n = Number(res.revoked) || 0;
				this.notify(n == 1 ? _('Signed out 1 other session.') : _('Signed out %d other sessions.').format(n));
				return this.refresh();
			}
			if (isPartialSessionError(res)) {
				this.showBanner(sessionErrorText(res, true));
				return this.refresh();
			}
			if (btn) btn.disabled = false;
			this.showBanner(errorText(res));
		}).catch(() => {
			if (this.pageStatus) this.pageStatus.textContent = '';
			if (btn) btn.disabled = false;
			dom.content(this.banner, _('Could not sign out other sessions.'));
		});
	},

	notify(text) {
		if (typeof ui.addNotification == 'function')
			ui.addNotification(null, E('p', {}, [ text ]), 'info');
	},

	showBanner(text) {
		if (this.banner)
			dom.content(this.banner, text || '');
	},

	roleSelect(selected, disabled, id) {
		const desc = E('p', { 'class': 'ew-adm-role-desc' }, [ roleInfo(selected).desc ]);
		const sel = E('select', {
			'id': id || null,
			'name': 'role',
			'class': 'cbi-input-select',
			'disabled': disabled ? '' : null,
			'change': () => { desc.textContent = roleInfo(sel.value).desc; }
		}, ROLES.map((r) => E('option', { 'value': r.id, 'selected': r.id == selected ? '' : null }, [ r.label ])));
		return { sel, desc };
	},

	openCreateModal() {
		if (!this.writable || typeof ui.showModal != 'function')
			return;

		const ids = {
			username: fieldId('create-username'),
			display: fieldId('create-display'),
			role: fieldId('create-role'),
			password: fieldId('create-password'),
			confirm: fieldId('create-confirm'),
			current: fieldId('create-current')
		};
		const userIn = E('input', { 'id': ids.username, 'type': 'text', 'name': 'username', 'autocomplete': 'off', 'required': '' });
		const nameIn = E('input', { 'id': ids.display, 'type': 'text', 'name': 'display_name', 'maxlength': '64', 'autocomplete': 'off' });
		const { sel: roleSel, desc: roleDesc } = this.roleSelect('network_admin', false, ids.role);
		const pwIn = E('input', { 'id': ids.password, 'type': 'password', 'name': 'password', 'autocomplete': 'new-password', 'maxlength': String(MAX_PASSWORD_LEN), 'required': '' });
		const cfmIn = E('input', { 'id': ids.confirm, 'type': 'password', 'name': 'confirm_password', 'autocomplete': 'new-password', 'maxlength': String(MAX_PASSWORD_LEN), 'required': '' });
		const curIn = E('input', { 'id': ids.current, 'type': 'password', 'name': 'current_password', 'autocomplete': 'current-password', 'required': '' });
		const errEl = E('p', { 'class': 'u-pw-err', 'role': 'alert', 'hidden': '' });
		const statusEl = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status', 'data-dialog-status': '1' });
		const saveBtn = E('button', { 'type': 'submit', 'class': 'btn cbi-button-positive important' }, [ _('Create administrator') ]);
		let dlg = null;
		const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': () => dlg?.close() }, [ _('Cancel') ]);

		const setErr = (msg) => { errEl.textContent = msg || ''; errEl.hidden = !msg; };

		const form = E('form', {
			'class': 'u-pw-form',
			'submit': (ev) => {
				ev.preventDefault();
				if (saveBtn.disabled) return;
				const username = String(userIn.value || '').trim();
				const displayName = String(nameIn.value || '').trim();
				const role = roleSel.value;
				const password = pwIn.value;
				const confirm = cfmIn.value;
				const currentPw = curIn.value;

				if (username == 'root')
					return setErr(ERRORS.reserved_username);
				if (!USERNAME_RE.test(username))
					return setErr(ERRORS.invalid_username);
				if (passwordBytes(password) < MIN_PASSWORD_LEN)
					return setErr(ERRORS.password_too_short);
				if (passwordBytes(password) > MAX_PASSWORD_LEN)
					return setErr(ERRORS.password_too_long);
				if (password != confirm)
					return setErr(_('Passwords do not match.'));
				if (!currentPw)
					return setErr(_('Enter your current password to confirm.'));

				setErr('');
				statusEl.textContent = _('Saving…');
				saveBtn.disabled = true;
				Promise.resolve().then(() => callCreate(username, password, role, displayName, currentPw)).then((res) => {
					if (res?.ok) {
						statusEl.textContent = '';
						clearPasswordFields(form);
						if (dlg?.current())
							dlg.close();
						this.notify(_('Account created.'));
						return this.refresh();
					}
					if (isPartialSessionError(res)) {
						if (res.saved === true) {
							statusEl.textContent = '';
							clearPasswordFields(form);
							if (dlg?.current())
								dlg.close();
							this.showBanner(errorText(res));
							return this.refresh();
						}
						saveBtn.disabled = false;
						statusEl.textContent = '';
						setErr(sessionErrorText(res, false));
						return;
					}
					saveBtn.disabled = false;
					statusEl.textContent = '';
					applyStepUpError(setErr, res, _('Could not create account.'), this.currentUser == 'root', form);
				}).catch(() => {
					saveBtn.disabled = false;
					statusEl.textContent = '';
					setErr(_('Could not create account.'));
				});
			}
		}, [
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.username }, [ _('Username') ]), userIn ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.display }, [ _('Display name (optional)') ]), nameIn ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.role }, [ _('Role') ]), roleSel, roleDesc ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.password }, [ _('Password') ]), pwIn ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.confirm }, [ _('Confirm password') ]), cfmIn ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.current }, [ _('Your current password') ]), curIn ]),
			statusEl,
			errEl,
			E('div', { 'class': 'right' }, [ cancelBtn, ' ', saveBtn ])
		]);

		dlg = showOwnedModal(_('Add administrator'), [ form ]);
		userIn.focus?.();
	},

	openEditModal(acc) {
		if (!this.writable || !acc || typeof ui.showModal != 'function')
			return;

		const g = this.guardReasons(acc);
		const ids = {
			display: fieldId('edit-display'),
			role: fieldId('edit-role'),
			enabled: fieldId('edit-enabled'),
			current: fieldId('edit-current')
		};
		const nameIn = E('input', { 'id': ids.display, 'type': 'text', 'name': 'display_name', 'maxlength': '64', 'value': acc.display_name || '', 'autocomplete': 'off' });
		const { sel: roleSel, desc: roleDesc } = this.roleSelect(acc.role, !!g.roleLock, ids.role);
		const enabledDisabled = !acc.disabled && !!g.disableLock;
		const enabledCb = E('input', {
			'id': ids.enabled,
			'type': 'checkbox',
			'name': 'enabled',
			'checked': acc.disabled ? null : '',
			'disabled': enabledDisabled ? '' : null
		});
		const curIn = E('input', { 'id': ids.current, 'type': 'password', 'name': 'current_password', 'autocomplete': 'current-password', 'required': '' });
		const sessionNote = E('p', { 'class': 'ew-adm-note', 'data-session-warning': '1', 'hidden': '' }, [
			_('Active sessions for this account will be signed out.')
		]);
		const updateSessionNote = () => {
			const nextRole = g.roleLock ? acc.role : roleSel.value;
			const nextDisabled = enabledDisabled ? acc.disabled : !enabledCb.checked;
			const lowers = (ROLE_RANK[nextRole] || 0) < (ROLE_RANK[acc.role] || 0);
			const disables = !acc.disabled && nextDisabled;
			sessionNote.hidden = !(lowers || disables);
		};
		roleSel.addEventListener('change', updateSessionNote);
		enabledCb.addEventListener('change', updateSessionNote);
		updateSessionNote();
		const errEl = E('p', { 'class': 'u-pw-err', 'role': 'alert', 'hidden': '' });
		const statusEl = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status', 'data-dialog-status': '1' });
		const saveBtn = E('button', { 'type': 'submit', 'class': 'btn cbi-button-positive important' }, [ _('Save changes') ]);
		let dlg = null;
		const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': () => dlg?.close() }, [ _('Cancel') ]);

		const setErr = (msg) => { errEl.textContent = msg || ''; errEl.hidden = !msg; };

		const form = E('form', {
			'class': 'u-pw-form',
			'submit': (ev) => {
				ev.preventDefault();
				if (saveBtn.disabled) return;
				const nextDisplay = String(nameIn.value || '').trim();
				const roleArg = (!g.roleLock && roleSel.value !== acc.role) ? roleSel.value : undefined;
				const disabledArg = (!enabledDisabled && (!enabledCb.checked) !== !!acc.disabled) ? !enabledCb.checked : undefined;
				const displayArg = nextDisplay !== (acc.display_name || '') ? nextDisplay : undefined;
				if (roleArg === undefined && disabledArg === undefined && displayArg === undefined)
					return setErr(_('Nothing to save.'));
				const currentPw = curIn.value;
				if (!currentPw)
					return setErr(_('Enter your current password to confirm.'));

				setErr('');
				statusEl.textContent = _('Saving…');
				saveBtn.disabled = true;
				Promise.resolve().then(() => callUpdate(acc.username, roleArg, displayArg, disabledArg, currentPw)).then((res) => {
					if (res?.ok) {
						statusEl.textContent = '';
						clearPasswordFields(form);
						if (dlg?.current())
							dlg.close();
						this.notify(_('Account updated.'));
						return this.refresh();
					}
					if (isPartialSessionError(res)) {
						if (res.saved === true) {
							statusEl.textContent = '';
							clearPasswordFields(form);
							if (dlg?.current())
								dlg.close();
							this.showBanner(errorText(res));
							return this.refresh();
						}
						saveBtn.disabled = false;
						statusEl.textContent = '';
						setErr(sessionErrorText(res, false));
						return;
					}
					saveBtn.disabled = false;
					statusEl.textContent = '';
					applyStepUpError(setErr, res, _('Could not update account.'), this.currentUser == 'root', form);
				}).catch(() => {
					saveBtn.disabled = false;
					statusEl.textContent = '';
					setErr(_('Could not update account.'));
				});
			}
		}, [
			E('div', { 'class': 'u-pw-field' }, [ E('label', {}, [ _('Account') ]), E('span', { 'class': 'ew-adm-static' }, [ acc.username ]) ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.display }, [ _('Display name (optional)') ]), nameIn ]),
			E('div', { 'class': 'u-pw-field' }, [
				E('label', { 'for': ids.role }, [ _('Role') ]),
				roleSel,
				roleDesc,
				g.roleLock ? E('p', { 'class': 'ew-adm-note' }, [ g.roleLock ]) : ''
			]),
			E('div', { 'class': 'u-pw-field' }, [
				E('label', { 'for': ids.enabled, 'class': `ew-adm-check${enabledDisabled ? ' dis' : ''}` }, [ enabledCb, E('span', {}, [ _('Account enabled') ]) ]),
				enabledDisabled ? E('p', { 'class': 'ew-adm-note' }, [ g.disableLock ]) : ''
			]),
			sessionNote,
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.current }, [ _('Your current password') ]), curIn ]),
			statusEl,
			errEl,
			E('div', { 'class': 'right' }, [ cancelBtn, ' ', saveBtn ])
		]);

		dlg = showOwnedModal(`${_('Edit account')} — ${acc.username}`, [ form ]);
		nameIn.focus?.();
	},

	openToggleStatusModal(acc) {
		if (!this.writable || !acc || typeof ui.showModal != 'function')
			return;
		const g = this.guardReasons(acc);
		const disabling = !acc.disabled;
		if (disabling && g.disableLock)
			return;

		const currentId = fieldId('toggle-current');
		const curIn = E('input', { 'id': currentId, 'type': 'password', 'name': 'current_password', 'autocomplete': 'current-password', 'required': '' });
		const errEl = E('p', { 'class': 'u-pw-err', 'role': 'alert', 'hidden': '' });
		const statusEl = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status', 'data-dialog-status': '1' });
		const actionBtn = E('button', {
			'type': 'submit',
			'class': disabling ? 'btn cbi-button-negative important' : 'btn cbi-button-positive important'
		}, [ disabling ? _('Disable account') : _('Enable account') ]);
		let dlg = null;
		const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': () => dlg?.close() }, [ _('Cancel') ]);
		const setErr = (msg) => { errEl.textContent = msg || ''; errEl.hidden = !msg; };

		const form = E('form', {
			'class': 'u-pw-form',
			'submit': (ev) => {
				ev.preventDefault();
				if (actionBtn.disabled) return;
				const currentPw = curIn.value;
				if (!currentPw)
					return setErr(_('Enter your current password to confirm.'));
				setErr('');
				statusEl.textContent = _('Saving…');
				actionBtn.disabled = true;
				Promise.resolve().then(() => callUpdate(acc.username, undefined, undefined, disabling, currentPw)).then((res) => {
					if (res?.ok) {
						statusEl.textContent = '';
						clearPasswordFields(form);
						if (dlg?.current())
							dlg.close();
						this.notify(disabling ? _('Account disabled.') : _('Account enabled.'));
						return this.refresh();
					}
					if (isPartialSessionError(res)) {
						if (res.saved === true) {
							statusEl.textContent = '';
							clearPasswordFields(form);
							if (dlg?.current())
								dlg.close();
							this.showBanner(errorText(res));
							return this.refresh();
						}
						actionBtn.disabled = false;
						statusEl.textContent = '';
						setErr(sessionErrorText(res, false));
						return;
					}
					actionBtn.disabled = false;
					statusEl.textContent = '';
					applyStepUpError(setErr, res, _('Could not update account.'), this.currentUser == 'root', form);
				}).catch(() => {
					actionBtn.disabled = false;
					statusEl.textContent = '';
					setErr(_('Could not update account.'));
				});
			}
		}, [
			E('p', { 'class': 'ew-adm-confirm' }, [
				disabling
					? _('Disable %s? Active sessions for this account will be signed out immediately.').format(acc.username)
					: _('Enable %s so this account can sign in again?').format(acc.username)
			]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': currentId }, [ _('Your current password') ]), curIn ]),
			statusEl,
			errEl,
			E('div', { 'class': 'right' }, [ cancelBtn, ' ', actionBtn ])
		]);

		dlg = showOwnedModal(`${disabling ? _('Disable account') : _('Enable account')} — ${acc.username}`, [ form ]);
		curIn.focus?.();
	},

	openResetPasswordModal(acc) {
		if (!this.writable || !acc || typeof ui.showModal != 'function')
			return;
		const g = this.guardReasons(acc);
		if (g.resetLock)
			return;

		const ids = {
			newPassword: fieldId('reset-new'),
			confirm: fieldId('reset-confirm'),
			current: fieldId('reset-current')
		};
		const newIn = E('input', { 'id': ids.newPassword, 'type': 'password', 'name': 'new_password', 'autocomplete': 'new-password', 'maxlength': String(MAX_PASSWORD_LEN), 'required': '' });
		const cfmIn = E('input', { 'id': ids.confirm, 'type': 'password', 'name': 'confirm_password', 'autocomplete': 'new-password', 'maxlength': String(MAX_PASSWORD_LEN), 'required': '' });
		const curIn = E('input', { 'id': ids.current, 'type': 'password', 'name': 'current_password', 'autocomplete': 'current-password', 'required': '' });
		const sessionNote = E('p', { 'class': 'ew-adm-note', 'data-session-warning': '1' }, [
			acc.is_current
				? _('Active sessions for this account will be signed out, except your current session.')
				: _('Active sessions for this account will be signed out.')
		]);
		const errEl = E('p', { 'class': 'u-pw-err', 'role': 'alert', 'hidden': '' });
		const statusEl = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status', 'data-dialog-status': '1' });
		const saveBtn = E('button', { 'type': 'submit', 'class': 'btn cbi-button-positive important' }, [ _('Reset password') ]);
		let dlg = null;
		const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': () => dlg?.close() }, [ _('Cancel') ]);
		const setErr = (msg) => { errEl.textContent = msg || ''; errEl.hidden = !msg; };

		const form = E('form', {
			'class': 'u-pw-form',
			'submit': (ev) => {
				ev.preventDefault();
				if (saveBtn.disabled) return;
				const next = newIn.value;
				const confirm = cfmIn.value;
				const currentPw = curIn.value;

				if (passwordBytes(next) < MIN_PASSWORD_LEN)
					return setErr(ERRORS.password_too_short);
				if (passwordBytes(next) > MAX_PASSWORD_LEN)
					return setErr(ERRORS.password_too_long);
				if (next != confirm)
					return setErr(_('Passwords do not match.'));
				if (!currentPw)
					return setErr(_('Enter your current password to confirm.'));

				setErr('');
				statusEl.textContent = _('Saving…');
				saveBtn.disabled = true;
				Promise.resolve().then(() => callResetPassword(acc.username, next, currentPw)).then((res) => {
					if (res?.ok) {
						statusEl.textContent = '';
						clearPasswordFields(form);
						if (dlg?.current())
							dlg.close();
						this.notify(_('Password updated.'));
						return this.refresh();
					}
					if (isPartialSessionError(res)) {
						if (res.saved === true) {
							statusEl.textContent = '';
							clearPasswordFields(form);
							if (dlg?.current())
								dlg.close();
							this.showBanner(errorText(res));
							return this.refresh();
						}
						saveBtn.disabled = false;
						statusEl.textContent = '';
						setErr(sessionErrorText(res, false));
						return;
					}
					saveBtn.disabled = false;
					statusEl.textContent = '';
					applyStepUpError(setErr, res, _('Could not reset password.'), this.currentUser == 'root', form);
				}).catch(() => {
					saveBtn.disabled = false;
					statusEl.textContent = '';
					setErr(_('Could not reset password.'));
				});
			}
		}, [
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.newPassword }, [ _('New password') ]), newIn ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.confirm }, [ _('Confirm new password') ]), cfmIn ]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': ids.current }, [ _('Your current password') ]), curIn ]),
			sessionNote,
			statusEl,
			errEl,
			E('div', { 'class': 'right' }, [ cancelBtn, ' ', saveBtn ])
		]);

		dlg = showOwnedModal(`${_('Reset password')} — ${acc.username}`, [ form ]);
		newIn.focus?.();
	},

	openDeleteModal(acc) {
		if (!this.writable || !acc || typeof ui.showModal != 'function')
			return;
		const g = this.guardReasons(acc);
		if (g.deleteLock)
			return;

		const currentId = fieldId('delete-current');
		const curIn = E('input', { 'id': currentId, 'type': 'password', 'name': 'current_password', 'autocomplete': 'current-password', 'required': '' });
		const errEl = E('p', { 'class': 'u-pw-err', 'role': 'alert', 'hidden': '' });
		const statusEl = E('span', { 'class': 'ew-adm-timeout-msg', 'role': 'status', 'data-dialog-status': '1' });
		const delBtn = E('button', { 'type': 'submit', 'class': 'btn cbi-button-negative important' }, [ _('Delete account') ]);
		let dlg = null;
		const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': () => dlg?.close() }, [ _('Cancel') ]);
		const setErr = (msg) => { errEl.textContent = msg || ''; errEl.hidden = !msg; };

		const form = E('form', {
			'class': 'u-pw-form',
			'submit': (ev) => {
				ev.preventDefault();
				if (delBtn.disabled) return;
				const currentPw = curIn.value;
				if (!currentPw)
					return setErr(_('Enter your current password to confirm.'));

				setErr('');
				statusEl.textContent = _('Saving…');
				delBtn.disabled = true;
				Promise.resolve().then(() => callDelete(acc.username, currentPw)).then((res) => {
					if (res?.ok) {
						statusEl.textContent = '';
						clearPasswordFields(form);
						if (dlg?.current())
							dlg.close();
						this.notify(_('Account deleted.'));
						return this.refresh();
					}
					if (isPartialSessionError(res)) {
						if (res.saved === true) {
							statusEl.textContent = '';
							clearPasswordFields(form);
							if (dlg?.current())
								dlg.close();
							this.showBanner(errorText(res));
							return this.refresh();
						}
						delBtn.disabled = false;
						statusEl.textContent = '';
						setErr(sessionErrorText(res, false));
						return;
					}
					delBtn.disabled = false;
					statusEl.textContent = '';
					applyStepUpError(setErr, res, _('Could not delete account.'), this.currentUser == 'root', form);
				}).catch(() => {
					delBtn.disabled = false;
					statusEl.textContent = '';
					setErr(_('Could not delete account.'));
				});
			}
		}, [
			E('p', { 'class': 'ew-adm-confirm' }, [
				_('Delete account “%s”? This removes the account and signs out its active sessions.').format(acc.username)
			]),
			E('div', { 'class': 'u-pw-field' }, [ E('label', { 'for': currentId }, [ _('Your current password') ]), curIn ]),
			statusEl,
			errEl,
			E('div', { 'class': 'right' }, [ cancelBtn, ' ', delBtn ])
		]);

		dlg = showOwnedModal(`${_('Delete account')} — ${acc.username}`, [ form ]);
		curIn.focus?.();
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
