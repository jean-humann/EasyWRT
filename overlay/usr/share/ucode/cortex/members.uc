// SPDX-License-Identifier: GPL-2.0-only
// cortex.members: pure helpers for People profiles, instant pause and schedules.
//
// Needs only fs and cortex.common so it can be unit-tested directly on the
// build host. Follows OpenWrt 24.10.5 strict export function syntax.
'use strict';

import * as common from 'cortex.common';
import * as fs from 'fs';

export const CONF = 'easywrt-members';
export const TAG = '# easywrt-members';
export const CRONTAB = common.CRONTAB;
export const CRONTAB_LOCK = common.CRONTAB_LOCK;
export const CMD = '/usr/sbin/easywrt-members apply >/dev/null 2>&1';
export const LOCK_PATH = '/var/lock/easywrt-members.lock';
export const STATE_DIR = '/var/run/easywrt-members';
export const NFT_TABLE = 'inet fw4';
export const NFT_SET = 'paused_macs';
export const NFT_CHAIN = 'easywrt_members_forward';
export const MIN_VALID_TIME = 1700000000;
export const MAX_MEMBERS = 64;
export const MAX_SCHEDULES = 128;
export const MAX_MACS_PER_MEMBER = 64;
export const MAX_PAUSE_MINUTES = 10080; /* 7 days */
export const KINDS = [ 'adult', 'child', 'guest' ];
export const DNS_PRESETS = [ 'off', 'standard', 'kids', 'strict' ];

export function acquire_lock(lock_path) {
	const path = lock_path ?? LOCK_PATH;
	const lock = fs.open(path, 'ae', 0600);
	if (!lock || !lock.lock('xn') || fs.access(path + '.removing'))
		return null;
	return lock;
};

/* True when Unix timestamp `ts` looks like a valid wall-clock time (>= 1700000000) */
export function clock_valid(ts) {
	return type(ts) == 'int' && ts >= MIN_VALID_TIME;
};

/* True when s is not a string or contains any ASCII control character (including NUL/CR/LF) */
export function has_ctrl(s) {
	if (type(s) != 'string')
		return true;
	const n = length(s);
	for (let i = 0; i < n; i++) {
		const b = ord(s, i);
		if (b < 0x20 || b == 0x7f)
			return true;
	}
	return false;
};

/* POSIX ERE exact full-string match rejecting control characters */
export function exact_match(s, re) {
	if (type(s) != 'string' || has_ctrl(s))
		return null;
	const m = match(s, re);
	return (m && m[0] == s) ? m : null;
};

/* Normalize unicast non-zero non-broadcast MAC to uppercase XX:XX:XX:XX:XX:XX, else null */
export function normalize_mac(raw) {
	if (type(raw) != 'string' || has_ctrl(raw))
		return null;
	const s = trim(raw);
	const m = exact_match(s, /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/);
	if (!m)
		return null;
	const u = uc(s);
	if (u == '00:00:00:00:00:00' || u == 'FF:FF:FF:FF:FF:FF')
		return null;
	if ((hex(substr(u, 0, 2)) & 1) != 0)
		return null;
	return u;
};

/* True when MAC has the IEEE 802 Locally Administered Address (LAA) bit set (private/randomized MAC) */
export function is_private_mac(raw) {
	const norm = normalize_mac(raw);
	if (!norm)
		return false;
	return (hex(substr(norm, 0, 2)) & 0x02) != 0;
};

/* Valid UCI section identifier for member/schedule */
export function valid_id(id) {
	return exact_match(id, /^[a-z][a-z0-9_]{0,31}$/) != null;
};

/* Valid member name: trimmed 1..48 chars, no ASCII control characters */
export function valid_name(name) {
	if (type(name) != 'string' || has_ctrl(name))
		return false;
	const t = trim(name);
	const n = length(t);
	return n >= 1 && n <= 48;
};

/* Valid optional schedule label: trimmed 0..48 chars, no ASCII control characters */
export function valid_label(label) {
	if (label == null)
		return true;
	if (type(label) != 'string' || has_ctrl(label))
		return false;
	return length(trim(label)) <= 48;
};

/* Generate a deterministic UCI-safe section id from a display name, avoiding collisions */
export function make_id(name, existing_ids, prefix) {
	const pfx = prefix ?? 'm_';
	const used = {};
	if (type(existing_ids) == 'array') {
		for (let id in existing_ids)
			if (type(id) == 'string') used[id] = true;
	}
	else if (type(existing_ids) == 'object') {
		for (let k in keys(existing_ids))
			used[k] = true;
	}
	let slug = '';
	const low = lc(trim(type(name) == 'string' ? name : ''));
	for (let i = 0; i < length(low) && length(slug) < 16; i++) {
		const ch = substr(low, i, 1);
		if (match(ch, /^[a-z0-9]$/))
			slug += ch;
		else if (length(slug) > 0 && substr(slug, -1) != '_')
			slug += '_';
	}
	slug = replace(slug, /_+$/, '');
	if (!length(slug)) {
		let h = 5381;
		for (let i = 0; i < length(low); i++)
			h = ((h * 33) ^ ord(low, i)) & 0x7fffffff;
		slug = sprintf('%08x', h);
	}
	const base = substr(`${pfx}${slug}`, 0, 26);
	if (!used[base] && valid_id(base))
		return base;
	for (let n = 2; n < 1000; n++) {
		const cand = `${base}_${n}`;
		if (!used[cand] && valid_id(cand))
			return cand;
	}
	return `${pfx}${time()}`;
};

/* Strict 24-hour HH:MM -> [ hour, minute ], else null */
export function parse_time(t) {
	const m = exact_match(t, /^([01][0-9]|2[0-3]):([0-5][0-9])$/);
	return m ? [ +m[1], +m[2] ] : null;
};

/* Non-empty sorted deduplicated subset of 0..6 (Sun..Sat), else null */
export function parse_days(raw) {
	let items;
	if (type(raw) == 'array')
		items = raw;
	else if (type(raw) == 'string' && !has_ctrl(raw))
		items = filter(split(trim(raw), /[ \t,]+/), (x) => x != '');
	else
		return null;

	if (!length(items))
		return null;

	const seen = {};
	const out = [];

	for (let item in items) {
		let d;
		if (type(item) == 'int')
			d = item;
		else if (exact_match(item, /^[0-6]$/))
			d = +item;
		else
			return null;

		if (d < 0 || d > 6)
			return null;

		if (!seen[d]) {
			seen[d] = true;
			push(out, d);
		}
	}

	return sort(out, (a, b) => a - b);
};

/* Parse and validate list of unicast MACs -> { macs } or { error, message } */
export function parse_macs(raw) {
	if (raw == null || raw === '')
		return { macs: [] };

	let items;
	if (type(raw) == 'array')
		items = raw;
	else if (type(raw) == 'string' && !has_ctrl(raw))
		items = filter(split(trim(raw), /[ \t,]+/), (x) => x != '');
	else
		return { error: 'macs', message: 'macs must be a list of unicast MAC addresses' };

	const seen = {};
	const out = [];

	for (let item in items) {
		const norm = normalize_mac(item);
		if (!norm)
			return { error: 'macs', message: `invalid unicast MAC address: ${type(item) == 'string' ? substr(item, 0, 32) : ''}` };
		if (!seen[norm]) {
			seen[norm] = true;
			push(out, norm);
		}
	}

	if (length(out) > MAX_MACS_PER_MEMBER)
		return { error: 'macs', message: `at most ${MAX_MACS_PER_MEMBER} devices per person are supported` };

	return { macs: sort(out) };
};

/* Parse non-negative integer epoch (0 = manual/none), else null */
export function parse_epoch(raw) {
	if (raw == null || raw === '' || raw === false)
		return 0;
	if (type(raw) == 'int')
		return raw >= 0 ? raw : null;
	if (exact_match(raw, /^[0-9]{1,12}$/))
		return +raw;
	return null;
};

/* Validate and normalize a schedule object */
export function check_schedule(s, default_member) {
	if (type(s) != 'object')
		return { error: 'schedule', message: 'schedule must be an object' };

	const member = s.member ?? default_member;
	if (!valid_id(member))
		return { error: 'member', message: 'schedule must reference a valid member id' };

	if (s.id != null && s.id !== '' && !valid_id(s.id))
		return { error: 'id', message: 'schedule id must be a valid identifier' };

	if (!valid_label(s.label))
		return { error: 'label', message: 'label must be up to 48 characters without control characters' };

	const enabled = s.enabled === true || s.enabled == 1 || s.enabled == '1';
	const days = parse_days(s.days);
	if (!days)
		return { error: 'days', message: 'days must be a non-empty list of weekdays 0 (Sunday) to 6' };

	const start = parse_time(s.pause_start);
	if (!start)
		return { error: 'pause_start', message: 'pause_start must be HH:MM (24h)' };

	const end = parse_time(s.pause_end);
	if (!end)
		return { error: 'pause_end', message: 'pause_end must be HH:MM (24h)' };

	if (start[0] == end[0] && start[1] == end[1])
		return { error: 'pause_end', message: 'pause_start and pause_end must differ' };

	return {
		id: s.id && s.id !== '' ? s.id : null,
		member: member,
		label: trim(s.label ?? ''),
		enabled: enabled,
		days: days,
		pause_start: sprintf('%02d:%02d', start[0], start[1]),
		pause_end: sprintf('%02d:%02d', end[0], end[1])
	};
};

/* Validate and normalize a member profile object */
export function check_member(m) {
	if (type(m) != 'object')
		return { error: 'member', message: 'member must be an object' };

	if (m.id != null && m.id !== '' && !valid_id(m.id))
		return { error: 'id', message: 'member id must be a valid identifier' };

	if (!valid_name(m.name))
		return { error: 'name', message: 'name must be 1 to 48 characters without control characters' };

	const kind = m.kind == null || m.kind === '' ? 'adult' : m.kind;
	if (!exact_match(kind, /^(adult|child|guest)$/))
		return { error: 'kind', message: 'kind must be adult, child or guest' };

	const dns_preset = m.dns_preset == null || m.dns_preset === '' ? 'off' : m.dns_preset;
	if (!exact_match(dns_preset, /^(off|standard|kids|strict)$/))
		return { error: 'dns_preset', message: 'dns_preset must be off, standard, kids or strict' };

	const mac_res = parse_macs(m.macs != null ? m.macs : m.mac);
	if (mac_res.error)
		return mac_res;

	const paused = m.paused === true || m.paused == 1 || m.paused == '1';
	const pause_until = parse_epoch(m.pause_until);
	if (pause_until == null)
		return { error: 'pause_until', message: 'pause_until must be a non-negative epoch integer' };

	return {
		id: m.id && m.id !== '' ? m.id : null,
		name: trim(m.name),
		kind: kind,
		dns_preset: dns_preset,
		macs: mac_res.macs,
		paused: paused,
		pause_until: pause_until
	};
};

/*
 * Pure schedule window evaluation at `now_tm` ({ wday, hour, min }).
 * Same-day windows (pause_start < pause_end) apply on `days` in [start, end).
 * Overnight windows (pause_start > pause_end) start on `days` at pause_start
 * and end on (d + 1) % 7 at pause_end.
 */
export function is_schedule_active(schedule, now_tm) {
	const s = check_schedule(schedule, schedule?.member ?? 'm_check');
	if (s.error || !s.enabled)
		return false;

	const tm = now_tm ?? localtime();
	if (type(tm) != 'object')
		return false;

	let wday = tm.wday;
	const hour = tm.hour;
	const min = tm.min;

	/* ucode localtime() reports Sunday as 7 (ISO weekday); normalize to 0 */
	if (type(wday) == 'int' && wday == 7)
		wday = 0;

	if (type(wday) != 'int' || wday < 0 || wday > 6 ||
	    type(hour) != 'int' || hour < 0 || hour > 23 ||
	    type(min) != 'int' || min < 0 || min > 59)
		return false;

	const st = parse_time(s.pause_start);
	const en = parse_time(s.pause_end);
	const start_m = st[0] * 60 + st[1];
	const end_m = en[0] * 60 + en[1];
	const now_m = hour * 60 + min;

	if (start_m < end_m)
		return (wday in s.days) && now_m >= start_m && now_m < end_m;

	const prev_wday = (wday + 6) % 7;

	return ((wday in s.days) && now_m >= start_m) ||
	       ((prev_wday in s.days) && now_m < end_m);
};

/*
 * Evaluate effective pause state of a member at `now_epoch` (and optional `now_tm`).
 * Guards unset clock (< MIN_VALID_TIME): schedules and timed expiries do not fire
 * when clock is invalid; explicit manual pauses remain active.
 */
export function member_state(member, schedules, now_epoch, now_tm) {
	const valid_clk = clock_valid(now_epoch);
	const tm = now_tm ?? (valid_clk ? localtime(now_epoch) : null);

	const until = member.pause_until ?? 0;
	const manual_indefinite = !!member.paused && until == 0;
	const timed_active = valid_clk && until > 0 && until > now_epoch;
	const timed_expired = valid_clk && until > 0 && until <= now_epoch;
	const timed_pending_clock = !valid_clk && !!member.paused && until > 0;

	const m_scheds = filter(type(schedules) == 'array' ? schedules : [], (s) => s.member == member.id);
	const active_scheds = [];
	if (valid_clk && tm) {
		for (let s in m_scheds) {
			if (is_schedule_active(s, tm))
				push(active_scheds, s);
		}
	}

	const scheduled_active = length(active_scheds) > 0;
	const manual_or_timed = manual_indefinite || timed_active || timed_pending_clock;
	const paused = manual_or_timed || scheduled_active;

	let reason = 'active';
	if (manual_indefinite)
		reason = 'manual';
	else if (timed_active || timed_pending_clock)
		reason = 'timed';
	else if (scheduled_active)
		reason = 'schedule';

	return {
		paused: paused,
		manual_paused: manual_or_timed,
		scheduled_paused: scheduled_active,
		timed_expired: timed_expired,
		pause_until: (timed_active || timed_pending_clock) ? until : 0,
		reason: reason,
		active_schedules: active_scheds
	};
};

/*
 * Compute union of active paused MACs across all members and schedules,
 * plus per-member states and list of member ids with expired timed pauses.
 */
export function compute_paused_macs(members, schedules, now_epoch, now_tm) {
	const states = {};
	const paused_set = {};
	const expired_ids = [];

	for (let m in (type(members) == 'array' ? members : [])) {
		const st = member_state(m, schedules, now_epoch, now_tm);
		states[m.id] = st;
		if (st.timed_expired && (m.paused || (m.pause_until ?? 0) > 0))
			push(expired_ids, m.id);
		if (st.paused) {
			for (let mac in (m.macs ?? [])) {
				const norm = normalize_mac(mac);
				if (norm) paused_set[norm] = true;
			}
		}
	}

	return {
		paused_macs: sort(keys(paused_set)),
		member_states: states,
		expired_ids: sort(expired_ids),
		clock_valid: clock_valid(now_epoch)
	};
};

/*
 * Deterministic tagged crontab lines for all enabled schedules (start/end
 * minutes with overnight day wrap) and all active future `pause_until`
 * expirations. Event-driven — no polling daemon.
 */
export function cron_lines(members, schedules, now_epoch, cmd) {
	cmd ??= CMD;
	const member_ids = {};
	for (let m in (type(members) == 'array' ? members : []))
		if (m && valid_id(m.id)) member_ids[m.id] = true;

	const slots = {};

	for (let raw in (type(schedules) == 'array' ? schedules : [])) {
		const s = check_schedule(raw);
		if (s.error || !s.enabled || !member_ids[s.member])
			continue;

		const st = parse_time(s.pause_start);
		const en = parse_time(s.pause_end);
		const overnight = (st[0] * 60 + st[1]) > (en[0] * 60 + en[1]);

		const add_slot = (h, m, days) => {
			const key = sprintf('%02d:%02d', h, m);
			if (!slots[key])
				slots[key] = { h: h, m: m, days: {} };
			for (let d in days)
				slots[key].days[d] = true;
		};

		add_slot(st[0], st[1], s.days);
		add_slot(en[0], en[1], overnight ? map(s.days, (d) => (d + 1) % 7) : s.days);
	}

	const out = [];
	const seen_lines = {};

	for (let key in sort(keys(slots))) {
		const slot = slots[key];
		const ds = sort(map(keys(slot.days), (k) => +k), (a, b) => a - b);
		const dow = length(ds) == 7 ? '*' : join(',', ds);
		const line = `${slot.m} ${slot.h} * * ${dow} ${cmd} ${TAG}`;
		if (!seen_lines[line]) {
			seen_lines[line] = true;
			push(out, line);
		}
	}

	if (clock_valid(now_epoch)) {
		const expiry_lines = [];
		for (let m in (type(members) == 'array' ? members : [])) {
			const until = m?.pause_until ?? 0;
			if (type(until) != 'int' || until <= now_epoch)
				continue;
			/* Round up to the next whole minute so cron runs at or after expiry */
			const exp = int((until + 59) / 60) * 60;
			const tm = localtime(exp);
			if (type(tm) != 'object')
				continue;
			const line = `${tm.min} ${tm.hour} ${tm.mday} ${tm.mon} * ${cmd} ${TAG}`;
			if (!seen_lines[line]) {
				seen_lines[line] = true;
				push(expiry_lines, line);
			}
		}
		for (let line in sort(expiry_lines))
			push(out, line);
	}

	return out;
};

function cron_block(lines) {
	if (type(lines) == 'array')
		return length(lines) ? join('\n', lines) : null;
	return type(lines) == 'string' && length(lines) ? lines : null;
}

/* Replace (or remove when empty/null) all lines tagged TAG in crontab text */
export function crontab_merge(text, lines) {
	return common.crontab_merge(text, cron_block(lines), TAG);
};

/* Locked rewrite of root's crontab with our tagged lines (or removal) */
export function crontab_update(lines, path, install, lockdir) {
	return common.crontab_update(cron_block(lines), TAG, path, install, lockdir);
};

/* Collect all local router interface MACs from /sys/class/net/<dev>/address */
export function router_macs(sys_net_dir) {
	const dir = sys_net_dir ?? '/sys/class/net';
	const entries = fs.lsdir(dir);
	if (!entries)
		return [];
	const seen = {};
	for (let name in entries) {
		if (name == '.' || name == '..')
			continue;
		const raw = fs.readfile(`${dir}/${name}/address`, 64);
		const norm = raw != null ? normalize_mac(replace(raw, /[\r\n]+$/, '')) : null;
		if (norm)
			seen[norm] = true;
	}
	return sort(keys(seen));
};

function mac_from_hex12(s) {
	const m = exact_match(s, /^[0-9a-fA-F]{12}$/);
	if (!m) return null;
	const raw = sprintf('%s:%s:%s:%s:%s:%s',
		substr(s, 0, 2), substr(s, 2, 2), substr(s, 4, 2),
		substr(s, 6, 2), substr(s, 8, 2), substr(s, 10, 2));
	return normalize_mac(raw);
}

/* Collect all enrolled AP MACs safely from easywrt-aps config/state if present */
export function enrolled_ap_macs(aps_dir, aps_cache_dir) {
	const base = aps_dir ?? '/etc/easywrt-aps';
	const cache = aps_cache_dir ?? '/tmp/easywrt-aps';
	const seen = {};

	const entries = fs.lsdir(base);
	if (entries) {
		for (let name in entries) {
			if (name == '.' || name == '..')
				continue;
			const id_mac = mac_from_hex12(name);
			if (!id_mac)
				continue;
			const sub = `${base}/${name}`;
			const st = fs.lstat(sub);
			if (!st || st.type != 'directory')
				continue;
			if (fs.lstat(`${sub}/enabled`) || fs.lstat(`${sub}/proof`) || fs.lstat(`${sub}/key.pub`))
				seen[id_mac] = true;
		}
	}

	const cache_entries = fs.lsdir(cache);
	if (cache_entries) {
		for (let fname in cache_entries) {
			if (!exact_match(fname, /^[0-9a-fA-F]{12}\.json$/))
				continue;
			const path = `${cache}/${fname}`;
			const st = fs.lstat(path);
			if (!st || st.type != 'file' || st.size <= 0 || st.size > 262144)
				continue;
			let doc = null;
			try { doc = json(fs.readfile(path, 262144) ?? ''); } catch (e) { doc = null; }
			if (type(doc) != 'object')
				continue;
			const candidates = [];
			if (doc.mac) push(candidates, doc.mac);
			if (type(doc.mesh_macs) == 'array') {
				for (let mm in doc.mesh_macs) push(candidates, mm);
			}
			if (type(doc.ports) == 'array') {
				for (let p in doc.ports) if (p?.mac) push(candidates, p.mac);
			}
			for (let cand in candidates) {
				const norm = normalize_mac(cand);
				if (norm) seen[norm] = true;
			}
		}
	}

	return sort(keys(seen));
};

/*
 * Resolve a caller IPv4 address to its MAC via /proc/net/arp ONLY (never DHCP leases).
 * Returns normalized uppercase MAC, or null if not found / invalid / incomplete.
 */
export function arp_mac_for_ip(caller_ip, arp_path) {
	if (type(caller_ip) != 'string' || has_ctrl(caller_ip))
		return null;
	const ip = trim(caller_ip);
	if (!exact_match(ip, /^[0-9.]+$/))
		return null;
	const arr = iptoarr(ip);
	if (length(arr) != 4)
		return null;
	const norm_ip = arrtoip(arr);

	const raw = fs.readfile(arp_path ?? '/proc/net/arp', 262144);
	if (raw == null)
		return null;

	let found = null;
	for (let line in split(raw, '\n')) {
		const cols = split(trim(line), /[ \t]+/);
		if (length(cols) < 4 || cols[0] != norm_ip)
			continue;
		/* Flags column: 0x0 means incomplete ARP entry */
		if (cols[2] == '0x0')
			continue;
		const m = normalize_mac(cols[3]);
		if (!m)
			continue;
		if (found && found != m)
			return null;
		found = m;
	}
	return found;
};

/*
 * Operator anti-lockout check: refuse pausing any member containing a local
 * router MAC, an enrolled AP MAC, or the caller's own device MAC (from ARP).
 */
export function check_protected_macs(macs, opts) {
	opts ??= {};
	const list = [];
	for (let raw in (type(macs) == 'array' ? macs : [])) {
		const norm = normalize_mac(raw);
		if (norm) push(list, norm);
	}
	if (!length(list))
		return { protected: false };

	const r_macs = {};
	for (let m in router_macs(opts.sys_net_dir)) r_macs[m] = true;
	for (let m in list) {
		if (r_macs[m]) {
			return {
				protected: true,
				kind: 'router',
				mac: m,
				reason: 'Cannot pause a profile that includes a router network interface.'
			};
		}
	}

	const ap_macs = {};
	for (let m in enrolled_ap_macs(opts.aps_dir, opts.aps_cache_dir)) ap_macs[m] = true;
	for (let m in list) {
		if (ap_macs[m]) {
			return {
				protected: true,
				kind: 'ap',
				mac: m,
				reason: 'Cannot pause a profile that includes an enrolled access point.'
			};
		}
	}

	if (opts.caller_ip) {
		const caller_mac = arp_mac_for_ip(opts.caller_ip, opts.arp_path);
		if (caller_mac) {
			for (let m in list) {
				if (m == caller_mac) {
					return {
						protected: true,
						kind: 'caller',
						mac: m,
						reason: 'Cannot pause the device you are currently using.'
					};
				}
			}
		}
	}

	return { protected: false };
};

/*
 * Generate an atomic nft -f - script to sync inet fw4 paused_macs.
 * When `create_objects` is true, declares the set and forward hook chain inside
 * table inet fw4 before flushing/populating so enforcement works without a full fw4 reload.
 */
export function nft_sync_script(paused_macs, create_objects) {
	const clean = [];
	const seen = {};
	for (let raw in (type(paused_macs) == 'array' ? paused_macs : [])) {
		const norm = normalize_mac(raw);
		if (norm && !seen[norm]) {
			seen[norm] = true;
			push(clean, lc(norm));
		}
	}
	sort(clean);

	let script = '';
	if (create_objects) {
		script += `table ${NFT_TABLE} {\n`;
		script += `\tset ${NFT_SET} {\n\t\ttype ether_addr\n\t}\n`;
		script += `\tchain ${NFT_CHAIN} {\n\t\ttype filter hook forward priority -5; policy accept;\n\t\tether saddr @${NFT_SET} drop\n\t}\n`;
		script += `}\n`;
	}
	script += `flush set ${NFT_TABLE} ${NFT_SET}\n`;
	if (length(clean))
		script += `add element ${NFT_TABLE} ${NFT_SET} { ${join(', ', clean)} }\n`;
	return script;
};

/*
 * Strict conntrack flush IP validator (mirrors etc/init.d/cortex-block).
 * OpenWrt ends ALL connections if given an empty string or malformed write
 * (even a lone newline). Never allow anything outside [0-9a-fA-F.:] or
 * rejected by iptoarr().
 */
export function valid_conntrack_ip(addr) {
	if (type(addr) != 'string' || !length(addr) || length(addr) > 45)
		return null;
	if (!exact_match(addr, /^[0-9a-fA-F.:]+$/))
		return null;
	const arr = iptoarr(addr);
	if (!arr)
		return null;
	const norm = arrtoip(arr);
	if (!norm || norm == '0.0.0.0' || norm == '::')
		return null;
	return norm;
};

/* Parse `ip neigh show` output and return validated IPs matching any MAC in `target_macs` */
export function parse_ip_neigh(output, target_macs) {
	const want = {};
	for (let raw in (type(target_macs) == 'array' ? target_macs : [])) {
		const norm = normalize_mac(raw);
		if (norm) want[norm] = true;
	}
	if (!length(keys(want)) || type(output) != 'string')
		return [];

	const ips = {};
	for (let line in split(output, '\n')) {
		const cols = split(trim(line), /[ \t]+/);
		if (length(cols) < 4)
			continue;
		const ip = valid_conntrack_ip(cols[0]);
		if (!ip)
			continue;
		for (let i = 1; i + 1 < length(cols); i++) {
			if (cols[i] == 'lladdr') {
				const m = normalize_mac(cols[i + 1]);
				if (m && want[m])
					ips[ip] = true;
				break;
			}
		}
	}
	return sort(keys(ips));
};

/*
 * Flush open conntrack entries for validated IPs.
 * Writes each validated IP without trailing newline (exact cortex-block safety).
 */
export function flush_conntrack_ips(ips, conntrack_path) {
	const ct = conntrack_path ?? '/proc/net/nf_conntrack';
	const flushed = [];
	const skipped = [];

	const st = fs.lstat(ct);
	if (!st || st.type == 'symlink')
		return { flushed: flushed, skipped: type(ips) == 'array' ? ips : [] };

	const seen = {};
	for (let raw in (type(ips) == 'array' ? ips : [])) {
		const ip = valid_conntrack_ip(raw);
		if (!ip) {
			push(skipped, raw);
			continue;
		}
		if (seen[ip])
			continue;
		seen[ip] = true;
		/* Open write-only without truncating virtual procfs file; write exact IP bytes */
		const f = fs.open(ct, 'w');
		if (f) {
			const n = f.write(ip);
			f.close();
			if (n == length(ip))
				push(flushed, ip);
			else
				push(skipped, raw);
		}
		else {
			push(skipped, raw);
		}
	}

	return { flushed: flushed, skipped: skipped };
};

/* Sanitize text for single-line syslog audit messages */
export function sanitize_log_text(s, max_len) {
	max_len ??= 48;
	if (type(s) != 'string')
		return '';
	let out = '';
	for (let i = 0; i < length(s); i++) {
		const b = ord(s, i);
		if (b < 0x20 || b == 0x7f)
			out += ' ';
		else
			out += substr(s, i, 1);
	}
	out = trim(replace(out, /[ \t]+/g, ' '));
	return length(out) > max_len ? substr(out, 0, max_len) : out;
};

/* Format structured syslog event consumed by cortex.timeline */
export function format_log_event(action, reason, member_id, member_name, until_epoch) {
	const act = action == 'paused' ? 'paused' : 'resumed';
	const rsn = (reason in [ 'manual', 'timed', 'schedule', 'expired' ]) ? reason : 'manual';
	const id = valid_id(member_id) ? member_id : 'unknown';
	const name = sanitize_log_text(member_name, 48) || id;
	if (act == 'paused' && rsn == 'timed' && type(until_epoch) == 'int' && until_epoch > 0)
		return `${act} ${rsn} member=${id} until=${until_epoch} name=${name}`;
	return `${act} ${rsn} member=${id} name=${name}`;
};
