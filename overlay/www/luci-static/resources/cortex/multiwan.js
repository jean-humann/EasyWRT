'use strict';
'require baseclass';
'require dom';
'require rpc';
'require cortex.data as data';
// Modified by EasyWRT on 2026-12-28; based on luci-cortex by dtechterminal.

/*
 * Settings > Internet > WAN Failover (easywrt-addon-multiwan):
 * Active IPv4 failover with periodic reachability probes. The highest-priority
 * healthy WAN carries traffic; the next healthy WAN takes over if probes fail.
 * IPv4 only; IPv6 continues to follow interface route metrics.
 * Saved immediately via cortex.multiwan set. Licensed to the public under the
 * Apache License 2.0.
 */

const callStatus = rpc.declare({ object: 'cortex.multiwan', method: 'status', expect: { '': {} } });
const callSet = rpc.declare({ object: 'cortex.multiwan', method: 'set', params: [ 'mode', 'targets', 'interval', 'down', 'up', 'wans' ], expect: { '': {} } });

const LIMITS_FALLBACK = {
	intervals: [ 5, 10, 20, 30, 60 ],
	max_targets: 4,
	default_targets: [ '1.1.1.1', '8.8.8.8' ],
	down_default: 3,
	up_default: 3,
	rounds_min: 1,
	rounds_max: 10
};

function normalize(raw) {
	if (!raw || typeof raw != 'object' || Array.isArray(raw))
		return null;
	if (!Array.isArray(raw.wans) && !Array.isArray(raw.candidates) && typeof raw.mode != 'string')
		return null;

	const lim = Object.assign({}, LIMITS_FALLBACK, raw.limits && typeof raw.limits == 'object' ? raw.limits : null);
	const mode = raw.mode == 'failover' ? 'failover' : 'off';
	const targets = Array.isArray(raw.targets) && raw.targets.length
		? raw.targets.filter((t) => typeof t == 'string' && t)
		: lim.default_targets.slice();
	const interval = Number.isFinite(+raw.interval) && +raw.interval > 0 ? +raw.interval : 10;
	const down = Number.isFinite(+raw.down) && +raw.down > 0 ? +raw.down : lim.down_default;
	const up = Number.isFinite(+raw.up) && +raw.up > 0 ? +raw.up : lim.up_default;
	const wans = Array.isArray(raw.wans) ? raw.wans.filter((w) => w && typeof w.name == 'string').map((w) => ({
		name: w.name,
		priority: Number.isFinite(+w.priority) ? +w.priority : 1,
		enabled: w.enabled !== false,
		exists: w.exists !== false,
		up: !!w.up,
		device: typeof w.device == 'string' ? w.device : null,
		healthy: w.healthy === true ? true : w.healthy === false ? false : null,
		rtt: Number.isFinite(+w.rtt) && w.rtt !== null ? +w.rtt : null,
		share: Number.isFinite(+w.share) ? +w.share : 0
	})) : [];
	const candidates = Array.isArray(raw.candidates) ? raw.candidates.filter((n) => typeof n == 'string' && n) : [];
	const conflicts = Array.isArray(raw.conflicts)
		? raw.conflicts.filter((c) => c && typeof c.service == 'string').map((c) => ({
			service: c.service,
			reason: typeof c.reason == 'string' && c.reason ? c.reason : _('%s is enabled.').format(c.service)
		}))
		: [];

	return {
		running: !!raw.running,
		mode,
		targets,
		interval,
		down,
		up,
		steering: !!raw.steering,
		active: typeof raw.active == 'string' ? raw.active : null,
		error: typeof raw.error == 'string' && raw.error ? raw.error : null,
		updated: Number.isFinite(+raw.updated) && raw.updated !== null ? +raw.updated : null,
		ipv4_only: raw.ipv4_only !== false,
		conflicts,
		wans,
		candidates,
		limits: lim
	};
}

return baseclass.extend({
	status: () => Promise.resolve().then(() => callStatus()).then(normalize).catch(() => null),

	/* set: the cortex.set module; rawSt: status(); reload(): called after save */
	settings(set, rawSt, reload, opts) {
		const readonly = !!opts?.readonly;
		const st = normalize(rawSt) || normalize({ mode: 'off', wans: [], candidates: [] });
		const lim = st.limits;
		const intervals = [ ...new Set((lim.intervals || []).concat(st.interval ? [ st.interval ] : [])) ].sort((a, b) => a - b);
		const wans = st.wans.map((w) => Object.assign({}, w));
		const conflicts = st.conflicts;
		const hasConflict = conflicts.length > 0;
		const root = E('div', {});
		const msg = E('span', { 'class': 'u-ebar-msg', 'role': 'status' });
		let mode = st.mode;

		const health = (w) => {
			if (!w.exists) return set.chip(_('Missing interface'), 'off');
			if (!w.enabled) return set.chip(_('Not used'), 'off');
			if (!w.up) return set.status(false, _('Down'));
			if (w.healthy === false) return set.status(false, _('Probe failed'));
			return set.status(true, w.rtt != null ? _('Healthy · %s ms').format(Math.round(w.rtt)) : _('Up'));
		};

		const rows_box = E('div', {});
		const off_warn = E('div', { 'role': 'alert' });

		const syncOffWarn = () => {
			if (mode != 'failover' || !wans.length) {
				dom.content(off_warn, []);
				return;
			}
			const connected = wans.filter((w) => w.up);
			const allOff = connected.length ? connected.every((w) => !w.enabled) : wans.every((w) => !w.enabled);

			dom.content(off_warn, allOff ? [
				E('div', { 'class': 'u-sinfo warn' }, [
					data.icon('triangle-alert'),
					E('span', {}, [ connected.length
						? _('Every connected WAN has Use turned off. Saving will block LAN Internet access.')
						: _('Every WAN has Use turned off. Saving will block LAN Internet access.') ])
				])
			] : []);
		};

		const draw = () => {
			const rows = wans.map((w, i) => {
				const up = E('button', { 'type': 'button', 'class': 'btn cbi-button', 'title': _('Higher priority'), 'disabled': i == 0 ? '' : null,
					'click': () => { wans.splice(i - 1, 0, wans.splice(i, 1)[0]); draw(); } }, [ data.icon('arrow-up') ]);
				const down = E('button', { 'type': 'button', 'class': 'btn cbi-button', 'title': _('Lower priority'), 'disabled': i == wans.length - 1 ? '' : null,
					'click': () => { wans.splice(i + 1, 0, wans.splice(i, 1)[0]); draw(); } }, [ data.icon('arrow-down') ]);
				const on = E('input', { 'type': 'checkbox', 'class': 'u-toggle', 'role': 'switch', 'checked': w.enabled ? '' : null, 'aria-label': _('Use'),
					'change': (ev) => { w.enabled = ev.target.checked; syncOffWarn(); } });
				const del = E('button', { 'type': 'button', 'class': 'btn cbi-button', 'title': _('Remove'),
					'click': () => { wans.splice(i, 1); draw(); } }, [ data.icon('trash-2') ]);

				return { w, i, up, down, on, del };
			});

			if (readonly) rows.forEach((r) => { r.on.disabled = true; });
			const cols = [
				[ _('Priority'), (r) => String(r.i + 1) ],
				[ _('WAN'), (r) => E('strong', {}, [ data.netLabel(r.w.name) ]) ],
				[ _('Status'), (r) => health(r.w) ],
				[ _('Traffic'), (r) => st.steering && r.w.share ? _('Active') : (st.active == r.w.name && st.running ? _('Active') : '-') ],
				[ _('Use'), (r) => r.on ]
			];
			if (!readonly)
				cols.push([ '', (r) => E('span', { 'style': 'display:inline-flex;gap:4px;white-space:nowrap' }, [ r.up, r.down, r.del ]), 'u-tr' ]);

			const table = set.table(cols, rows, null, _('No WAN is assigned to failover yet.'));

			const extra = readonly ? [] : st.candidates.filter((n) => !wans.some((w) => w.name == n));
			const add = extra.length ? E('select', { 'class': 'cbi-input-select', 'style': 'max-width:240px;margin-top:8px', 'aria-label': _('Add a WAN'), 'change': (ev) => {
				if (!ev.target.value) return;
				wans.push({ name: ev.target.value, enabled: true, exists: true, up: false, healthy: null, rtt: null, share: 0 });
				draw();
			} }, [ E('option', { 'value': '' }, [ _('Add a WAN…') ]) ].concat(extra.map((n) => E('option', { 'value': n }, [ data.netLabel(n) ])))) : '';

			dom.content(rows_box, [ table, add ]);
			syncOffWarn();
		};

		const save = E('button', { 'type': 'button', 'class': 'btn cbi-button-action' }, [ _('Save') ]);
		const syncSaveState = () => {
			save.disabled = hasConflict && mode == 'failover';
		};

		const modeSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Failover Mode'), 'change': (ev) => {
			mode = ev.target.value;
			syncSaveState();
			draw();
		} }, [
			[ 'off', _('Off') ],
			[ 'failover', _('Active failover (IPv4)') ]
		].map(([ v, t ]) => E('option', { 'value': v, 'selected': v == mode ? '' : null }, [ t ])));

		const targets = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': st.targets.join(', '), 'aria-label': _('Health Check Targets') });
		const interval = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Check Every') },
			intervals.map((s) => E('option', { 'value': s, 'selected': s == st.interval ? '' : null }, [ _('%d seconds').format(s) ])));
		const row = (label, ctl, help) => E('div', { 'class': 'u-frow' }, [
			E('div', { 'class': 'u-flabel' }, [ label ]),
			E('div', { 'class': 'u-fctl' }, [ ctl, help ? E('div', { 'class': 'u-fhelp' }, [ help ]) : '' ])
		]);

		let state;
		let warn = false;
		const unused = st.wans.some((w) => !w.enabled) ? ' ' + _('WANs with Use off carry no LAN traffic.') : '';

		if (hasConflict) {
			warn = true;
			state = [ 'triangle-alert', conflicts.map((c) => c.reason).join(' ') ];
		}
		else if (st.mode == 'off') {
			state = [ 'info', _('Off. Traffic follows interface route metrics without active health probes.') ];
		}
		else if (!st.running) {
			warn = true;
			state = [ 'triangle-alert', _('The failover monitor is not running.') ];
		}
		else if (st.error) {
			warn = true;
			state = [ 'triangle-alert', _('Failover steering error: %s').format(st.error) ];
		}
		else if (!st.steering) {
			state = [ 'info', _('Waiting for a second WAN. With only one WAN up, all traffic goes through it.') ];
		}
		else if (!st.active) {
			warn = true;
			state = [ 'triangle-alert', _('No enabled WAN is up, so LAN devices have no Internet access.') ];
		}
		else {
			state = [ 'circle-check', _('Active WAN: %s. The next healthy WAN takes over if probes fail.').format(data.netLabel(st.active)) + unused ];
		}

		if (readonly) {
			modeSel.disabled = targets.disabled = interval.disabled = save.disabled = true;
		}

		save.addEventListener('click', (ev) => {
			if (readonly) return;
			if (hasConflict && mode == 'failover') {
				dom.content(msg, conflicts[0].reason);
				msg.className = 'u-ebar-msg u-bad';
				return;
			}

			const t = data.splitList(targets.value);

			if (!t.length || t.length > lim.max_targets || t.some((x) => !data.IP4.test(x))) {
				dom.content(msg, _('Enter 1 to %d IPv4 addresses to ping.').format(lim.max_targets));
				msg.className = 'u-ebar-msg u-bad';
				return;
			}
			ev.currentTarget.disabled = true;
			callSet(mode, t, +interval.value, st.down, st.up, wans.map((w) => ({ name: w.name, enabled: !!w.enabled })))
				.then((r) => {
					if (!r?.ok) throw new Error(r?.error || _('Saving failed'));
					return typeof reload == 'function' ? reload() : null;
				}).catch((e) => {
					syncSaveState();
					dom.content(msg, e.message);
					msg.className = 'u-ebar-msg u-bad';
				});
		});

		syncSaveState();
		draw();

		dom.content(root, [
			E('div', { 'class': `u-sinfo${warn ? ' warn' : ''}` }, [ data.icon(state[0]), E('span', {}, [ state[1] ]) ]),
			E('div', { 'class': 'u-form' }, [
				row(_('Mode'), modeSel, _('Uses one WAN at a time in priority order and switches when health probes fail. IPv4 only; IPv6 continues to follow interface route metrics.'))
			]),
			E('div', { 'style': 'margin:8px 0 12px' }, [
				E('div', { 'class': 'u-flabel', 'style': 'padding:0 0 6px' }, [ _('WAN Priority') ]),
				rows_box
			]),
			E('div', { 'class': 'u-form' }, [
				row(_('Health Check Targets'), targets, _('Pinged through each enabled WAN. A WAN fails after %d missed rounds and recovers after %d good rounds.').format(st.down, st.up)),
				row(_('Check Every'), interval),
				off_warn,
				readonly ? '' : E('div', { 'class': 'u-frow' }, [ E('div', { 'class': 'u-flabel' }), E('div', { 'class': 'u-sacts' }, [ save, msg ]) ])
			])
		]);

		return root;
	}
});
