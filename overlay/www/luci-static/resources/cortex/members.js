'use strict';
'require baseclass';
'require dom';
'require rpc';
'require ui';
'require cortex.ui as cui';

/*
 * Optional People (members) UI module for EasyWRT Clients.
 * Dynamically loaded by view/cortex/clients.js only when easywrt-addon-members
 * is installed.
 */

const MAC_RE = /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/;
const TIME_RE = /^([01][0-9]|2[0-3]):([0-5][0-9])$/;
const DAYS = [
	[ 0, _('Sun') ],
	[ 1, _('Mon') ],
	[ 2, _('Tue') ],
	[ 3, _('Wed') ],
	[ 4, _('Thu') ],
	[ 5, _('Fri') ],
	[ 6, _('Sat') ]
];
const DNS_PRESET_OPTIONS = [
	[ 'off', _('Off — No DNS filtering override') ],
	[ 'standard', _('Standard — Safe browsing & ad filtering') ],
	[ 'kids', _('Kids — SafeSearch & parental control') ],
	[ 'strict', _('Strict — Kids + social & gaming services blocked') ]
];

let _callList = null;
let _syncWarning = '';
let _callSave = null;
let _callDelete = null;
let _callPause = null;
let _callResume = null;
let _callAccess = null;

function callList() {
	_callList ??= rpc.declare({ object: 'easywrt.members', method: 'list', reject: true });
	return _callList();
}

function callerIp() {
	return document.querySelector('meta[name="cx-remote"]')?.content || undefined;
}

function callSave(id, name, kind, macs, schedules, dnsPreset) {
	_callSave ??= rpc.declare({
		object: 'easywrt.members',
		method: 'save',
		params: [ 'id', 'name', 'kind', 'macs', 'schedules', 'dns_preset', 'caller_ip' ],
		reject: true
	});
	return _callSave(id, name, kind, macs, schedules, dnsPreset, callerIp());
}

function callDelete(id) {
	_callDelete ??= rpc.declare({ object: 'easywrt.members', method: 'delete', params: [ 'id' ], reject: true });
	return _callDelete(id);
}

function callPause(id, minutes, until) {
	_callPause ??= rpc.declare({
		object: 'easywrt.members',
		method: 'pause',
		params: [ 'id', 'minutes', 'until', 'caller_ip' ],
		reject: true
	});
	return _callPause(id, minutes, until, callerIp());
}

function callResume(id) {
	_callResume ??= rpc.declare({ object: 'easywrt.members', method: 'resume', params: [ 'id' ], reject: true });
	return _callResume(id);
}

function callAccess(scope, object, fn) {
	_callAccess ??= rpc.declare({
		object: 'session',
		method: 'access',
		params: [ 'scope', 'object', 'function' ],
		reject: true
	});
	return _callAccess(scope, object, fn);
}

function normalizeMac(mac) {
	if (typeof mac !== 'string')
		return null;
	const s = mac.trim();
	if (!MAC_RE.test(s))
		return null;
	return s.toUpperCase();
}

function isPrivateMac(mac) {
	const norm = normalizeMac(mac);
	if (!norm)
		return false;
	const first = parseInt(norm.slice(0, 2), 16);
	return (first & 1) === 0 && (first & 2) !== 0;
}

function kindLabel(kind) {
	if (kind === 'child') return _('Child');
	if (kind === 'guest') return _('Guest');
	return _('Adult');
}

function dnsPresetLabel(preset) {
	if (preset === 'standard') return _('Standard');
	if (preset === 'kids') return _('Kids');
	if (preset === 'strict') return _('Strict');
	return '';
}

function isAdguardPaired(state) {
	return !!(state && state.adguard && state.adguard.paired === true);
}

function updateSyncWarning(res) {
	const ag = res && res.adguard_sync;
	if (ag && ag.paired === true && ag.synced !== true)
		_syncWarning = _('Profile changes were saved, but AdGuard Home could not be reached right now.');
	else if (ag)
		_syncWarning = '';
}

function formatClock(epoch) {
	const n = Number(epoch);
	if (!Number.isFinite(n) || n <= 0)
		return '';
	const d = new Date(n * 1000);
	const hh = String(d.getHours()).padStart(2, '0');
	const mm = String(d.getMinutes()).padStart(2, '0');
	return `${hh}:${mm}`;
}

function untilTomorrowEpoch(nowMs = Date.now()) {
	const d = new Date(nowMs);
	const target = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 7, 0, 0, 0);
	if (target.getTime() <= nowMs + 60000)
		target.setDate(target.getDate() + 1);
	return Math.floor(target.getTime() / 1000);
}

function memberForMac(state, mac) {
	const norm = normalizeMac(mac);
	if (!norm || !state || !Array.isArray(state.members))
		return null;
	return state.members.find((m) => Array.isArray(m.macs) && m.macs.some((x) => normalizeMac(x) === norm)) || null;
}

function errorMessage(res, fallback) {
	if (res && typeof res === 'object') {
		if (res.error === 'protected_device')
			return res.reason || _('Cannot pause this device because it is required to manage the router.');
		if (res.message)
			return String(res.message);
		if (res.error)
			return String(res.error);
	}
	if (res instanceof Error && res.message)
		return res.message;
	return fallback || _('Request failed.');
}

function statusBadge(member) {
	if (!member.paused)
		return E('span', { 'class': 'u-muted' }, [ _('Active') ]);

	if (member.reason === 'timed' && member.pause_until > 0)
		return E('span', { 'class': 'u-chip bad' }, [ _('Paused until %s').format(formatClock(member.pause_until)) ]);

	if (member.reason === 'schedule')
		return E('span', { 'class': 'u-chip warn' }, [ _('Scheduled') ]);

	return E('span', { 'class': 'u-chip bad' }, [ _('Paused') ]);
}

function scheduleSummary(member) {
	const list = Array.isArray(member.schedules) ? member.schedules : [];
	const enabled = list.filter((s) => s && s.enabled !== false);
	if (!list.length)
		return E('span', { 'class': 'u-muted' }, [ _('None') ]);
	if (enabled.length === 1) {
		const s = enabled[0];
		const label = s.label ? `${s.label} · ` : '';
		return E('span', {}, [ `${label}${s.pause_start}–${s.pause_end}` ]);
	}
	if (!enabled.length)
		return E('span', { 'class': 'u-muted' }, [ _('%d disabled').format(list.length) ]);
	return E('span', {}, [ _('%d schedules').format(enabled.length) ]);
}

function deviceSummary(member, clientsByMac) {
	const macs = Array.isArray(member.macs) ? member.macs : [];
	if (!macs.length)
		return E('span', { 'class': 'u-muted' }, [ _('No devices') ]);

	let online = 0;
	let hasPrivate = false;
	for (const mac of macs) {
		const norm = normalizeMac(mac);
		if (!norm) continue;
		if (clientsByMac.get(norm)?.online)
			online++;
		if (isPrivateMac(norm))
			hasPrivate = true;
	}

	const countText = macs.length === 1
		? (online ? _('1 online / 1 device') : _('0 online / 1 device'))
		: _('%d online / %d devices').format(online, macs.length);

	return E('span', { 'class': 'u-cl-two' }, [
		E('span', {}, [ countText ]),
		hasPrivate
			? E('span', {
				'class': 'u-cl-sub',
				'data-tip': _('One or more devices use a private (randomized) MAC address and may change address on reconnect.')
			}, [ _('Includes private MAC') ])
			: ''
	]);
}

return baseclass.extend({
	isPrivateMac: isPrivateMac,
	normalizeMac: normalizeMac,
	untilTomorrowEpoch: untilTomorrowEpoch,
	memberForMac: memberForMac,

	async load(clientWritable = true) {
		const res = await callList().catch(() => null);
		if (!res || !Array.isArray(res.members))
			return null;

		let writable = false;
		if (clientWritable !== false) {
			writable = await callAccess('ubus', 'easywrt.members', 'save').then(
				(r) => r === true || r?.access === true,
				() => false
			);
		}

		return {
			members: res.members,
			now: res.now || 0,
			clock_valid: res.clock_valid !== false,
			adguard: (res.adguard && typeof res.adguard === 'object')
				? res.adguard
				: { installed: false, paired: false, available: false },
			writable: writable
		};
	},

	openEditor(member, clients, state, onRefresh) {
		const isEdit = !!(member && member.id);
		const existingMacs = new Set((member?.macs || []).map(normalizeMac).filter(Boolean));
		const knownClients = new Map();

		for (const c of clients || []) {
			if (c.gateway) continue;
			const norm = normalizeMac(c.mac);
			if (!norm) continue;
			knownClients.set(norm, c);
		}
		for (const mac of existingMacs) {
			if (!knownClients.has(mac))
				knownClients.set(mac, { mac: mac, display: mac, online: false });
		}

		const ownerOf = new Map();
		for (const other of state?.members || []) {
			if (isEdit && other.id === member.id) continue;
			for (const mac of other.macs || []) {
				const norm = normalizeMac(mac);
				if (norm) ownerOf.set(norm, other.name || other.id);
			}
		}

		const nameIn = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'maxlength': 48,
			'value': member?.name || '',
			'placeholder': _('e.g. Alex'),
			'aria-label': _('Name')
		});

		const kindSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Profile type') }, [
			E('option', { 'value': 'adult', 'selected': (!member?.kind || member.kind === 'adult') ? '' : null }, [ _('Adult') ]),
			E('option', { 'value': 'child', 'selected': member?.kind === 'child' ? '' : null }, [ _('Child') ]),
			E('option', { 'value': 'guest', 'selected': member?.kind === 'guest' ? '' : null }, [ _('Guest') ])
		]);

		const showDns = isAdguardPaired(state);
		const initialPreset = dnsPresetLabel(member?.dns_preset) ? member.dns_preset : 'off';
		const dnsSel = showDns ? E('select', { 'class': 'cbi-input-select', 'aria-label': _('DNS Filtering') },
			DNS_PRESET_OPTIONS.map(([ val, label ]) => E('option', {
				'value': val,
				'selected': initialPreset === val ? '' : null
			}, [ label ]))
		) : null;

		const selectedMacs = new Set(existingMacs);
		const deviceList = E('div', { 'class': 'u-members-devices' },
			[ ...knownClients.entries() ]
				.sort((a, b) => String(a[1].display || a[0]).localeCompare(String(b[1].display || b[0])))
				.map(([ mac, c ]) => {
					const priv = isPrivateMac(mac);
					const prevOwner = ownerOf.get(mac);
					const cb = E('input', {
						'type': 'checkbox',
						'checked': selectedMacs.has(mac) ? '' : null,
						'change': (ev) => {
							if (ev.target.checked) selectedMacs.add(mac);
							else selectedMacs.delete(mac);
						}
					});
					const subParts = [ mac ];
					if (prevOwner) subParts.push(_('Currently: %s').format(prevOwner));
					if (priv) subParts.push(_('Private MAC'));
					return E('label', { 'class': 'u-check' }, [
						cb,
						E('span', { 'class': 'u-cl-two' }, [
							E('span', {}, [ c.display || mac ]),
							E('span', { 'class': 'u-cl-sub' }, [ subParts.join(' · ') ])
						])
					]);
				})
		);

		const schedules = (member?.schedules || []).map((s) => ({
			enabled: s.enabled !== false,
			label: s.label || '',
			days: Array.isArray(s.days) ? s.days.slice() : [ 0, 1, 2, 3, 4, 5, 6 ],
			pause_start: s.pause_start || '21:00',
			pause_end: s.pause_end || '07:00'
		}));

		const schedBox = E('div', { 'class': 'u-members-scheds' });
		const renderSchedules = () => {
			if (!schedules.length) {
				dom.content(schedBox, E('p', { 'class': 'u-muted' }, [ _('No schedules configured.') ]));
				return;
			}
			dom.content(schedBox, schedules.map((s, idx) => {
				const enabledCb = E('input', {
					'type': 'checkbox',
					'checked': s.enabled ? '' : null,
					'aria-label': _('Schedule enabled'),
					'change': (ev) => { s.enabled = ev.target.checked; }
				});
				const labelIn = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'maxlength': 48,
					'value': s.label,
					'placeholder': _('Label (optional, e.g. Bedtime)'),
					'aria-label': _('Schedule label'),
					'input': (ev) => { s.label = ev.target.value; }
				});
				const startIn = E('input', {
					'type': 'time',
					'class': 'cbi-input-text',
					'value': s.pause_start,
					'aria-label': _('Start time'),
					'change': (ev) => { s.pause_start = ev.target.value; }
				});
				const endIn = E('input', {
					'type': 'time',
					'class': 'cbi-input-text',
					'value': s.pause_end,
					'aria-label': _('End time'),
					'change': (ev) => { s.pause_end = ev.target.value; }
				});
				const dayBtns = DAYS.map(([ d, text ]) => {
					const active = s.days.includes(d);
					const b = E('button', {
						'type': 'button',
						'class': active ? 'btn cbi-button-positive' : 'btn',
						'aria-pressed': String(active),
						'click': () => {
							const pos = s.days.indexOf(d);
							if (pos >= 0) s.days.splice(pos, 1);
							else s.days.push(d);
							s.days.sort((a, b) => a - b);
							const on = s.days.includes(d);
							b.setAttribute('aria-pressed', String(on));
							b.className = on ? 'btn cbi-button-positive' : 'btn';
						}
					}, [ text ]);
					return b;
				});
				const rmBtn = E('button', {
					'type': 'button',
					'class': 'btn',
					'click': () => { schedules.splice(idx, 1); renderSchedules(); }
				}, [ _('Remove') ]);

				return E('div', { 'class': 'u-members-srow' }, [
					E('div', { 'class': 'u-acts-row' }, [
						E('label', { 'class': 'u-check' }, [ enabledCb, E('span', {}, [ _('Enabled') ]) ]),
						labelIn,
						rmBtn
					]),
					E('div', { 'class': 'u-acts-row' }, [
						E('span', { 'class': 'u-muted' }, [ _('Pause from') ]),
						startIn,
						E('span', { 'class': 'u-muted' }, [ _('to') ]),
						endIn
					]),
					E('div', { 'class': 'u-acts-row', 'role': 'group', 'aria-label': _('Days') }, dayBtns)
				]);
			}));
		};
		renderSchedules();

		const addSchedBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': () => {
				schedules.push({ enabled: true, label: '', days: [ 0, 1, 2, 3, 4, 5, 6 ], pause_start: '21:00', pause_end: '07:00' });
				renderSchedules();
			}
		}, [ _('Add schedule') ]);

		const errBox = E('div', { 'class': 'u-acts-msg u-bad', 'role': 'alert' });
		const setErr = (text) => { dom.content(errBox, text || ''); };

		let busy = false;
		const saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-positive',
			'click': async () => {
				if (busy) return;
				const name = nameIn.value.trim();
				if (!name || name.length > 48)
					return setErr(_('Enter a name (1 to 48 characters).'));

				const cleanScheds = [];
				for (const s of schedules) {
					if (!s.days.length)
						return setErr(_('Select at least one day for each schedule.'));
					if (!TIME_RE.test(s.pause_start) || !TIME_RE.test(s.pause_end) || s.pause_start === s.pause_end)
						return setErr(_('Schedule start and end times must be valid HH:MM and different.'));
					cleanScheds.push({
						enabled: s.enabled !== false,
						label: String(s.label || '').trim(),
						days: s.days.slice(),
						pause_start: s.pause_start,
						pause_end: s.pause_end
					});
				}

				busy = true;
				saveBtn.disabled = true;
				setErr('');
				try {
					const nextPreset = showDns ? dnsSel.value : (member?.dns_preset || undefined);
					const res = await callSave(isEdit ? member.id : null, name, kindSel.value, [ ...selectedMacs ], cleanScheds, nextPreset);
					if (!res || res.ok !== true) {
						setErr(errorMessage(res, _('Could not save person.')));
						busy = false;
						saveBtn.disabled = false;
						return;
					}
					updateSyncWarning(res);
					ui.hideModal();
					if (onRefresh) await onRefresh();
				}
				catch (e) {
					setErr(errorMessage(e, _('Could not save person.')));
					busy = false;
					saveBtn.disabled = false;
				}
			}
		}, [ _('Save') ]);

		const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': () => ui.hideModal() }, [ _('Cancel') ]);

		let confirmDelete = false;
		const delBtn = isEdit ? E('button', {
			'type': 'button',
			'class': 'btn cbi-button-negative',
			'click': async () => {
				if (busy) return;
				if (!confirmDelete) {
					confirmDelete = true;
					dom.content(delBtn, _('Confirm delete'));
					setErr(_('Click Confirm delete to remove %s and its schedules.').format(member.name || member.id));
					return;
				}
				busy = true;
				delBtn.disabled = true;
				saveBtn.disabled = true;
				setErr('');
				try {
					const res = await callDelete(member.id);
					if (!res || res.ok !== true) {
						setErr(errorMessage(res, _('Could not delete person.')));
						confirmDelete = false;
						dom.content(delBtn, _('Delete'));
						busy = false;
						delBtn.disabled = false;
						saveBtn.disabled = false;
						return;
					}
					updateSyncWarning(res);
					ui.hideModal();
					if (onRefresh) await onRefresh();
				}
				catch (e) {
					setErr(errorMessage(e, _('Could not delete person.')));
					confirmDelete = false;
					dom.content(delBtn, _('Delete'));
					busy = false;
					delBtn.disabled = false;
					saveBtn.disabled = false;
				}
			}
		}, [ _('Delete') ]) : null;

		const body = [
			E('div', { 'class': 'u-psec-form' }, [
				E('label', { 'class': 'u-flabel' }, [ _('Name') ]),
				nameIn,
				E('label', { 'class': 'u-flabel' }, [ _('Profile type') ]),
				kindSel,
				showDns ? E('label', { 'class': 'u-flabel' }, [ _('DNS Filtering') ]) : null,
				dnsSel,
				E('label', { 'class': 'u-flabel' }, [ _('Assigned devices') ]),
				knownClients.size ? deviceList : E('p', { 'class': 'u-muted' }, [ _('No known devices available yet.') ]),
				E('label', { 'class': 'u-flabel' }, [ _('Pause schedules') ]),
				schedBox,
				E('div', { 'class': 'u-acts-row' }, [ addSchedBtn ]),
				errBox
			].filter(Boolean)),
			E('div', { 'class': 'right u-acts-row' }, [ delBtn, cancelBtn, saveBtn ].filter(Boolean))
		];

		ui.showModal(isEdit ? _('Edit %s').format(member.name || member.id) : _('Add person'), body);
	},

	renderPeople({ state, clients, writable, onRefresh }) {
		const members = Array.isArray(state?.members) ? state.members : [];
		const canWrite = writable === true && state?.writable !== false;
		const agPaired = isAdguardPaired(state);
		const clientsByMac = new Map();
		for (const c of clients || []) {
			const norm = normalizeMac(c.mac);
			if (norm) clientsByMac.set(norm, c);
		}

		const statusEl = E('div', { 'class': 'u-acts-msg', 'role': 'status' });
		const setStatus = (text, cls = '') => {
			statusEl.className = `u-acts-msg ${cls}`.trim();
			dom.content(statusEl, text || '');
		};

		const runPause = async (m, opts) => {
			setStatus('');
			try {
				const res = await callPause(m.id, opts.minutes, opts.until);
				if (!res || res.ok !== true) {
					setStatus(errorMessage(res, _('Could not pause internet access.')), 'u-bad');
					return;
				}
				if (onRefresh) await onRefresh();
			}
			catch (e) {
				setStatus(errorMessage(e, _('Could not pause internet access.')), 'u-bad');
			}
		};

		const runResume = async (m) => {
			setStatus('');
			try {
				const res = await callResume(m.id);
				if (!res || res.ok !== true) {
					setStatus(errorMessage(res, _('Could not resume internet access.')), 'u-bad');
					return;
				}
				if (onRefresh) await onRefresh();
			}
			catch (e) {
				setStatus(errorMessage(e, _('Could not resume internet access.')), 'u-bad');
			}
		};

		const pausedCount = members.filter((m) => m.paused).length;
		const summaryText = pausedCount
			? _('%d people · %d paused').format(members.length, pausedCount)
			: _('%d people').format(members.length);

		const headerBar = E('div', { 'class': 'u-cl-bar' }, [
			E('span', { 'class': 'u-muted' }, [ summaryText ]),
			canWrite ? E('button', {
				'type': 'button',
				'class': 'btn cbi-button-positive',
				'click': () => this.openEditor(null, clients, state, onRefresh)
			}, [ _('Add person') ]) : ''
		]);

		const hasEnabledSched = members.some((m) => (m.schedules || []).some((s) => s.enabled !== false));
		const clockNote = (state?.clock_valid === false && hasEnabledSched)
			? E('div', { 'class': 'u-note', 'role': 'status' }, [
				E('strong', {}, [ _('Waiting for clock sync') ]),
				E('span', {}, [ _('Schedules will run automatically once the router clock is synchronized.') ])
			])
			: '';

		const syncWarnEl = _syncWarning
			? E('div', { 'class': 'u-acts-msg u-warn', 'role': 'status' }, [ _syncWarning ])
			: '';

		if (!members.length) {
			return E('div', { 'class': 'u-members-pane' }, [
				headerBar,
				syncWarnEl,
				statusEl,
				E('div', { 'class': 'u-note', 'role': 'status' }, [
					E('strong', {}, [ _('No people yet') ]),
					E('span', {}, [ _('Group devices by person to pause internet access or set schedules.') ])
				])
			]);
		}

		const rows = members.map((m) => {
			let actionCell = null;
			if (canWrite) {
				const menu = E('div', { 'class': 'u-acts-row u-members-pmenu', 'hidden': '' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': () => runPause(m, {}) }, [ _('Manual') ]),
					E('button', { 'type': 'button', 'class': 'btn', 'click': () => runPause(m, { minutes: 15 }) }, [ _('15 min') ]),
					E('button', { 'type': 'button', 'class': 'btn', 'click': () => runPause(m, { minutes: 60 }) }, [ _('1 hour') ]),
					E('button', { 'type': 'button', 'class': 'btn', 'click': () => runPause(m, { until: untilTomorrowEpoch() }) }, [ _('Until tomorrow') ])
				]);
				const toggleBtn = m.paused
					? E('button', { 'type': 'button', 'class': 'btn', 'click': () => runResume(m) }, [ _('Resume') ])
					: E('button', {
						'type': 'button',
						'class': 'btn',
						'aria-expanded': 'false',
						'click': () => {
							const show = menu.hidden;
							menu.hidden = !show;
							toggleBtn.setAttribute('aria-expanded', String(show));
						}
					}, [ _('Pause') ]);
				const editBtn = E('button', {
					'type': 'button',
					'class': 'btn',
					'click': () => this.openEditor(m, clients, state, onRefresh)
				}, [ _('Edit') ]);
				actionCell = E('td', {}, [
					E('div', { 'class': 'u-acts-row' }, [ toggleBtn, editBtn ]),
					m.paused ? '' : menu
				]);
			}

			const presetText = agPaired ? dnsPresetLabel(m.dns_preset) : '';

			return E('tr', { 'data-member-id': m.id }, [
				E('td', { 'class': 'u-c-name' }, [
					E('span', { 'class': 'u-cl-two' }, [
						E('span', { 'class': 'u-name' }, [
							m.name || m.id,
							presetText ? E('span', { 'class': 'u-chip off', 'data-dns-preset': m.dns_preset }, [ presetText ]) : ''
						]),
						E('span', { 'class': 'u-cl-sub' }, [ kindLabel(m.kind) ])
					])
				]),
				E('td', {}, [ deviceSummary(m, clientsByMac) ]),
				E('td', {}, [ scheduleSummary(m) ]),
				E('td', {}, [ statusBadge(m) ]),
				actionCell
			].filter(Boolean));
		});

		const table = E('div', { 'class': 'u-tbl-wrap' }, [
			E('div', { 'class': 'u-tbl-viewport' }, [
				E('table', { 'class': 'u-tbl' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, [ _('Person') ]),
							E('th', {}, [ _('Devices') ]),
							E('th', {}, [ _('Schedules') ]),
							E('th', {}, [ _('Status') ]),
							canWrite ? E('th', {}, [ _('Actions') ]) : null
						].filter(Boolean))
					]),
					E('tbody', {}, rows)
				])
			])
		]);

		return E('div', { 'class': 'u-members-pane' }, [ headerBar, clockNote, syncWarnEl, statusEl, table ]);
	},

	clientSection(client, state, writable, onRefresh) {
		if (!client || client.gateway || !state || !Array.isArray(state.members))
			return '';

		const mac = normalizeMac(client.mac);
		if (!mac)
			return '';

		const canWrite = writable === true && state.writable !== false;
		const owner = memberForMac(state, mac);
		const priv = isPrivateMac(mac);
		const msg = E('div', { 'class': 'u-acts-msg', 'role': 'status' });

		if (!canWrite) {
			return cui.section(_('Person'), [
				...cui.kv([
					[ _('Assigned to'), owner ? owner.name : _('Unassigned') ],
					[ _('Access'), owner ? statusBadge(owner) : null ]
				]),
				priv ? E('p', { 'class': 'u-muted' }, [ _('This device uses a private (randomized) MAC address.') ]) : ''
			], { id: 'client.person' });
		}

		const select = E('select', {
			'class': 'cbi-input-select',
			'aria-label': _('Assign to person')
		}, [
			E('option', { 'value': '', 'selected': !owner ? '' : null }, [ _('Unassigned') ]),
			...state.members.map((m) => E('option', {
				'value': m.id,
				'selected': owner && owner.id === m.id ? '' : null
			}, [ m.name || m.id ]))
		]);

		select.addEventListener('change', async () => {
			const targetId = select.value;
			select.disabled = true;
			dom.content(msg, '');
			msg.className = 'u-acts-msg';
			try {
				let res;
				if (!targetId) {
					if (!owner) { select.disabled = false; return; }
					const nextMacs = (owner.macs || []).filter((x) => normalizeMac(x) !== mac);
					res = await callSave(owner.id, owner.name, owner.kind, nextMacs, owner.schedules || [], owner.dns_preset || undefined);
				}
				else {
					const target = state.members.find((m) => m.id === targetId);
					if (!target) { select.disabled = false; return; }
					const nextMacs = [ ...new Set([ ...(target.macs || []).map(normalizeMac).filter(Boolean), mac ]) ];
					res = await callSave(target.id, target.name, target.kind, nextMacs, target.schedules || [], target.dns_preset || undefined);
				}
				if (!res || res.ok !== true) {
					select.value = owner ? owner.id : '';
					select.disabled = false;
					msg.className = 'u-acts-msg u-bad';
					dom.content(msg, errorMessage(res, _('Could not update assignment.')));
					return;
				}
				updateSyncWarning(res);
				if (onRefresh) await onRefresh();
			}
			catch (e) {
				select.value = owner ? owner.id : '';
				select.disabled = false;
				msg.className = 'u-acts-msg u-bad';
				dom.content(msg, errorMessage(e, _('Could not update assignment.')));
			}
		});

		return cui.section(_('Person'), [
			E('label', { 'class': 'u-flabel' }, [ _('Assign to person') ]),
			select,
			owner && owner.paused ? E('div', { 'class': 'u-acts-row' }, [ statusBadge(owner) ]) : '',
			priv ? E('p', { 'class': 'u-muted' }, [ _('This device uses a private (randomized) MAC address.') ]) : '',
			msg
		], { id: 'client.person' });
	}
});
