// SPDX-License-Identifier: GPL-2.0-only
// rpcd ucode plugin: object "easywrt.members", optional People profiles,
// instant pause and schedules.
//
//   list                                   -> { members, paused_macs, clock_valid, cron_ok, now }
//   status                                 -> { member_count, paused_members, paused_macs, clock_valid, cron_ok, now }
//   save   { id?, name, kind, macs, ... }  -> { ok, member, members, paused_macs, cron_ok }
//   delete { id }                          -> { ok, deleted, members, paused_macs, cron_ok }
//   pause  { id, minutes?, until?, caller_ip? } -> { ok, member, members, paused_macs, cron_ok }
//   resume { id }                          -> { ok, member, members, paused_macs, cron_ok }
//   apply                                  -> { ok, paused_macs, flushed_ips, cron_ok }
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import * as mem from 'cortex.members';
import * as adguard from 'cortex.members_adguard';

const CONF = mem.CONF;
const CONFIG = '/etc/config/easywrt-members';
const CLI = '/usr/sbin/easywrt-members';
const CRON_INIT = '/etc/init.d/cron';
const CRONTAB = mem.CRONTAB;
const LOGGER_BIN = '/usr/bin/logger';
const SYS_NET = '/sys/class/net';
const APS_DIR = '/etc/easywrt-aps';
const APS_CACHE = '/tmp/easywrt-aps';
const ARP_PATH = '/proc/net/arp';
const ADGUARD_CONFIG = '/etc/adguardhome/adguardhome.yaml';
const ADGUARD_ACCESS_DIR = '/etc/easywrt-protection';
const ADGUARD_BIN = '/usr/bin/AdGuardHome';
const ADGUARD_INIT = '/etc/init.d/adguardhome';
const ADGUARD_SKIP_PERM = false;

function current_epoch() {
	const override = getenv('MEMBERS_TEST_TIME');
	if (override && mem.exact_match(override, /^[0-9]{1,12}$/))
		return +override;
	return time();
}

function read_all(c) {
	const members = [];
	const by_id = {};
	const schedules = [];
	const sched_by_member = {};

	c.foreach(CONF, 'member', (s) => {
		const v = mem.check_member({ ...s, id: s['.name'] });
		if (v.error || by_id[v.id])
			return;
		by_id[v.id] = v;
		sched_by_member[v.id] = [];
		push(members, v);
	});

	c.foreach(CONF, 'schedule', (s) => {
		const v = mem.check_schedule({ ...s, id: s['.name'] });
		if (v.error || !by_id[v.member])
			return;
		push(schedules, v);
		push(sched_by_member[v.member], v);
	});

	return { members, by_id, schedules, sched_by_member };
}

function cron_ok(members, schedules, now) {
	if (!fs.access(CRON_INIT, 'x'))
		return false;

	const needed = mem.cron_lines(members, schedules, now);
	if (!length(needed))
		return true;

	const text = fs.readfile(CRONTAB) ?? '';
	if (index(text, mem.TAG) < 0)
		return false;

	return system(`${CRON_INIT} running >/dev/null 2>&1`) == 0;
}

function adguard_opts() {
	return {
		config_path: ADGUARD_CONFIG,
		access_dir: ADGUARD_ACCESS_DIR,
		adguard_bin: ADGUARD_BIN,
		adguard_init: ADGUARD_INIT,
		skip_perm_check: ADGUARD_SKIP_PERM
	};
}

function adguard_status_from_sync(sync_res) {
	if (type(sync_res) != 'object')
		return adguard.probe(adguard_opts());
	const out = {
		installed: !!sync_res.installed,
		paired: !!sync_res.paired,
		available: !!sync_res.available
	};
	if (sync_res.error)
		out.error = sync_res.error;
	return out;
}

function build_list(c, now, ag_override) {
	const data = read_all(c);
	const eval_res = mem.compute_paused_macs(data.members, data.schedules, now);
	const valid_clk = eval_res.clock_valid;
	const tm = valid_clk ? localtime(now) : null;

	const out = [];
	for (let m in data.members) {
		const st = eval_res.member_states[m.id];
		const devices = [];
		let has_private = false;
		for (let mac in m.macs) {
			const priv = mem.is_private_mac(mac);
			if (priv) has_private = true;
			push(devices, { mac: mac, private_mac: priv });
		}
		const scheds = [];
		for (let s in (data.sched_by_member[m.id] ?? [])) {
			push(scheds, {
				id: s.id,
				member: s.member,
				label: s.label,
				enabled: s.enabled,
				days: s.days,
				pause_start: s.pause_start,
				pause_end: s.pause_end,
				active: valid_clk && tm ? mem.is_schedule_active(s, tm) : false
			});
		}
		push(out, {
			id: m.id,
			name: m.name,
			kind: m.kind,
			dns_preset: m.dns_preset,
			macs: m.macs,
			devices: devices,
			has_private_mac: has_private,
			paused: st.paused,
			manual_paused: st.manual_paused,
			scheduled_paused: st.scheduled_paused,
			pause_until: st.pause_until,
			reason: st.reason,
			schedules: scheds
		});
	}

	const res = {
		members: out,
		paused_macs: eval_res.paused_macs,
		clock_valid: valid_clk,
		cron_ok: cron_ok(data.members, data.schedules, now),
		now: now
	};
	if (ag_override !== false)
		res.adguard = ag_override != null ? ag_override : adguard.probe(adguard_opts());
	return res;
}

function run_cli(subcmd, fallback_error) {
	if (!fs.access(CLI, 'x'))
		return { ok: false, error: 'members helper is unavailable' };

	const p = fs.popen(`${CLI} ${subcmd}`);
	const out = p ? p.read('all') : '';
	const rc = p ? p.close() : 1;

	let parsed = null;
	try { parsed = json(out); } catch (e) { parsed = null; }

	if (rc != 0 || type(parsed) != 'object' || parsed.ok !== true)
		return { ok: false, error: parsed?.error ?? fallback_error };

	return parsed;
}

function ensure_config() {
	if (!fs.access(CONFIG, 'r'))
		fs.writefile(CONFIG, '');
}

function log_audit(msg) {
	if (fs.access(LOGGER_BIN, 'x'))
		system([ LOGGER_BIN, '-t', 'easywrt-members', msg ]);
}

function protect_opts(caller_ip) {
	return {
		sys_net_dir: SYS_NET,
		aps_dir: APS_DIR,
		aps_cache_dir: APS_CACHE,
		caller_ip: caller_ip,
		arp_path: ARP_PATH
	};
}

const methods = {
	list: {
		call: function() {
			return build_list(cursor(), current_epoch());
		}
	},

	status: {
		call: function() {
			const res = build_list(cursor(), current_epoch());
			const paused_count = length(filter(res.members, (m) => m.paused));
			return {
				member_count: length(res.members),
				paused_members: paused_count,
				paused_macs: res.paused_macs,
				clock_valid: res.clock_valid,
				cron_ok: res.cron_ok,
				now: res.now,
				adguard: res.adguard
			};
		}
	},

	save: {
		args: { id: '', name: '', kind: '', dns_preset: '', macs: [], paused: false, pause_until: 0, schedules: [], caller_ip: '' },
		call: function(req) {
			const a = req.args && type(req.args) == 'object' ? req.args : {};
			const v = mem.check_member({
				id: a.id,
				name: a.name,
				kind: a.kind,
				dns_preset: a.dns_preset,
				macs: a.macs,
				paused: a.paused,
				pause_until: a.pause_until
			});

			if (v.error)
				return { ok: false, error: v.message, field: v.error };

			const lock = mem.acquire_lock();
			if (!lock)
				return { ok: false, error: 'members helper is busy' };

			ensure_config();
			const c = cursor();
			const existing = read_all(c);
			const is_update = v.id != null && !!existing.by_id[v.id];

			if (!is_update && length(existing.members) >= mem.MAX_MEMBERS) {
				lock.close();
				return { ok: false, error: `at most ${mem.MAX_MEMBERS} people profiles are supported` };
			}

			const used_ids = {};
			c.foreach(CONF, null, (s) => { used_ids[s['.name']] = true; });
			const sid = v.id ?? mem.make_id(v.name, used_ids, 'm_');

			/* Preserve paused state and dns_preset on update unless explicitly provided */
			const prev_m = existing.by_id[sid];
			const next_paused = exists(a, 'paused') && a.paused != null ? v.paused : (prev_m ? prev_m.paused : false);
			const next_until = exists(a, 'pause_until') && a.pause_until != null ? v.pause_until : (prev_m ? prev_m.pause_until : 0);
			const next_preset = exists(a, 'dns_preset') && a.dns_preset != null && a.dns_preset !== '' ? v.dns_preset : (prev_m ? prev_m.dns_preset : 'off');

			/* Validate schedules if provided */
			let next_scheds = null;
			if (exists(a, 'schedules') && a.schedules != null) {
				if (type(a.schedules) != 'array') {
					lock.close();
					return { ok: false, error: 'schedules must be an array', field: 'schedules' };
				}
				const other_sched_count = length(filter(existing.schedules, (s) => s.member != sid));
				if (other_sched_count + length(a.schedules) > mem.MAX_SCHEDULES) {
					lock.close();
					return { ok: false, error: `at most ${mem.MAX_SCHEDULES} schedules are supported`, field: 'schedules' };
				}
				next_scheds = [];
				for (let raw_s in a.schedules) {
					const sv = mem.check_schedule({ ...raw_s, member: sid }, sid);
					if (sv.error) {
						lock.close();
						return { ok: false, error: sv.message, field: sv.error };
					}
					push(next_scheds, sv);
				}
			}

			/* Anti-lockout guard if saving an actively paused profile */
			if (next_paused || next_until > 0) {
				const chk = mem.check_protected_macs(v.macs, protect_opts(a.caller_ip));
				if (chk.protected) {
					lock.close();
					return { ok: false, error: 'protected_device', kind: chk.kind, mac: chk.mac, reason: chk.reason };
				}
			}

			/* Ensure each MAC belongs to at most one person */
			if (length(v.macs)) {
				const claimed = {};
				for (let mac in v.macs) claimed[mac] = true;
				for (let other in existing.members) {
					if (other.id == sid) continue;
					const kept = filter(other.macs, (m) => !claimed[m]);
					if (length(kept) != length(other.macs)) {
						if (length(kept))
							c.set(CONF, other.id, 'mac', kept);
						else
							c.delete(CONF, other.id, 'mac');
					}
				}
			}

			c.set(CONF, sid, 'member');
			c.set(CONF, sid, 'name', v.name);
			c.set(CONF, sid, 'kind', v.kind);
			if (next_preset && next_preset != 'off')
				c.set(CONF, sid, 'dns_preset', next_preset);
			else
				c.delete(CONF, sid, 'dns_preset');
			if (length(v.macs))
				c.set(CONF, sid, 'mac', v.macs);
			else
				c.delete(CONF, sid, 'mac');
			c.set(CONF, sid, 'paused', next_paused ? '1' : '0');
			c.set(CONF, sid, 'pause_until', '' + next_until);

			if (next_scheds != null) {
				/* Remove old schedules for this member and write validated ones */
				for (let old_s in (existing.sched_by_member[sid] ?? []))
					c.delete(CONF, old_s.id);
				const s_used = {};
				c.foreach(CONF, null, (s) => { s_used[s['.name']] = true; });
				for (let idx = 0; idx < length(next_scheds); idx++) {
					const sv = next_scheds[idx];
					let sc_id = (sv.id && !s_used[sv.id]) ? sv.id : mem.make_id(`${sid}_${sv.label || idx + 1}`, s_used, 's_');
					s_used[sc_id] = true;
					c.set(CONF, sc_id, 'schedule');
					c.set(CONF, sc_id, 'member', sid);
					c.set(CONF, sc_id, 'label', sv.label);
					c.set(CONF, sc_id, 'enabled', sv.enabled ? '1' : '0');
					c.set(CONF, sc_id, 'days', join(' ', sv.days));
					c.set(CONF, sc_id, 'pause_start', sv.pause_start);
					c.set(CONF, sc_id, 'pause_end', sv.pause_end);
				}
			}

			if (!c.commit(CONF)) {
				lock.close();
				return { ok: false, error: 'could not save member profile' };
			}
			lock.close();

			const synced = run_cli('sync', 'could not update root crontab');
			const applied = run_cli('apply', 'could not apply member pause state');
			if (!applied.ok)
				return { ok: false, error: applied.error };

			const ag_status = adguard_status_from_sync(applied.adguard_sync);
			const listed = build_list(cursor(), current_epoch(), ag_status);
			const saved = filter(listed.members, (m) => m.id == sid)[0] ?? null;
			return {
				ok: true,
				member: saved,
				members: listed.members,
				paused_macs: listed.paused_macs,
				cron_ok: synced.ok && listed.cron_ok,
				adguard: listed.adguard,
				adguard_sync: applied.adguard_sync ?? null
			};
		}
	},

	delete: {
		args: { id: '' },
		call: function(req) {
			const a = req.args && type(req.args) == 'object' ? req.args : {};
			if (!mem.valid_id(a.id))
				return { ok: false, error: 'invalid member id', field: 'id' };

			const lock = mem.acquire_lock();
			if (!lock)
				return { ok: false, error: 'members helper is busy' };

			const c = cursor();
			const existing = read_all(c);
			const found = !!existing.by_id[a.id];

			if (found) {
				c.delete(CONF, a.id);
				for (let s in (existing.sched_by_member[a.id] ?? []))
					c.delete(CONF, s.id);
				if (!c.commit(CONF)) {
					lock.close();
					return { ok: false, error: 'could not delete member profile' };
				}
			}
			lock.close();

			const synced = run_cli('sync', 'could not update root crontab');
			const applied = run_cli('apply', 'could not apply member pause state');
			if (!applied.ok)
				return { ok: false, error: applied.error };

			const ag_status = adguard_status_from_sync(applied.adguard_sync);
			const listed = build_list(cursor(), current_epoch(), ag_status);
			return {
				ok: true,
				deleted: found,
				members: listed.members,
				paused_macs: listed.paused_macs,
				cron_ok: synced.ok && listed.cron_ok,
				adguard: listed.adguard,
				adguard_sync: applied.adguard_sync ?? null
			};
		}
	},

	pause: {
		args: { id: '', minutes: 0, until: 0, caller_ip: '' },
		call: function(req) {
			const a = req.args && type(req.args) == 'object' ? req.args : {};
			if (!mem.valid_id(a.id))
				return { ok: false, error: 'invalid member id', field: 'id' };

			const lock = mem.acquire_lock();
			if (!lock)
				return { ok: false, error: 'members helper is busy' };

			const c = cursor();
			const existing = read_all(c);
			const m = existing.by_id[a.id];
			if (!m) {
				lock.close();
				return { ok: false, error: 'member not found' };
			}

			/* Operator anti-lockout check */
			const chk = mem.check_protected_macs(m.macs, protect_opts(a.caller_ip));
			if (chk.protected) {
				lock.close();
				return { ok: false, error: 'protected_device', kind: chk.kind, mac: chk.mac, reason: chk.reason };
			}

			const now = current_epoch();
			let pause_until = 0;
			const req_until = mem.parse_epoch(a.until);
			const req_mins = type(a.minutes) == 'int' ? a.minutes : (mem.exact_match(a.minutes, /^[0-9]{1,6}$/) ? +a.minutes : 0);

			if (req_until && req_until > 0) {
				if (!mem.clock_valid(now)) {
					lock.close();
					return { ok: false, error: 'clock_unset', reason: 'Router clock is not set; timed pause is unavailable.' };
				}
				if (req_until <= now) {
					lock.close();
					return { ok: false, error: 'until must be in the future', field: 'until' };
				}
				pause_until = req_until;
			}
			else if (req_mins > 0) {
				if (req_mins > mem.MAX_PAUSE_MINUTES) {
					lock.close();
					return { ok: false, error: `timed pause cannot exceed ${mem.MAX_PAUSE_MINUTES} minutes`, field: 'minutes' };
				}
				if (!mem.clock_valid(now)) {
					lock.close();
					return { ok: false, error: 'clock_unset', reason: 'Router clock is not set; timed pause is unavailable.' };
				}
				pause_until = now + req_mins * 60;
			}

			c.set(CONF, m.id, 'paused', '1');
			c.set(CONF, m.id, 'pause_until', '' + pause_until);
			if (!c.commit(CONF)) {
				lock.close();
				return { ok: false, error: 'could not save pause state' };
			}
			lock.close();

			log_audit(mem.format_log_event('paused', pause_until > 0 ? 'timed' : 'manual', m.id, m.name, pause_until));

			const synced = run_cli('sync', 'could not update root crontab');
			const applied = run_cli('apply --no-adguard', 'could not apply member pause state');
			if (!applied.ok)
				return { ok: false, error: applied.error };

			const listed = build_list(cursor(), current_epoch(), false);
			const updated = filter(listed.members, (x) => x.id == m.id)[0] ?? null;
			return {
				ok: true,
				member: updated,
				members: listed.members,
				paused_macs: listed.paused_macs,
				flushed_ips: applied.flushed_ips ?? [],
				cron_ok: synced.ok && listed.cron_ok
			};
		}
	},

	resume: {
		args: { id: '' },
		call: function(req) {
			const a = req.args && type(req.args) == 'object' ? req.args : {};
			if (!mem.valid_id(a.id))
				return { ok: false, error: 'invalid member id', field: 'id' };

			const lock = mem.acquire_lock();
			if (!lock)
				return { ok: false, error: 'members helper is busy' };

			const c = cursor();
			const existing = read_all(c);
			const m = existing.by_id[a.id];
			if (!m) {
				lock.close();
				return { ok: false, error: 'member not found' };
			}

			c.set(CONF, m.id, 'paused', '0');
			c.set(CONF, m.id, 'pause_until', '0');
			if (!c.commit(CONF)) {
				lock.close();
				return { ok: false, error: 'could not save resume state' };
			}
			lock.close();

			log_audit(mem.format_log_event('resumed', 'manual', m.id, m.name));

			const synced = run_cli('sync', 'could not update root crontab');
			const applied = run_cli('apply --no-adguard', 'could not apply member resume state');
			if (!applied.ok)
				return { ok: false, error: applied.error };

			const listed = build_list(cursor(), current_epoch(), false);
			const updated = filter(listed.members, (x) => x.id == m.id)[0] ?? null;
			return {
				ok: true,
				member: updated,
				members: listed.members,
				paused_macs: listed.paused_macs,
				cron_ok: synced.ok && listed.cron_ok
			};
		}
	},

	apply: {
		call: function() {
			const synced = run_cli('sync', 'could not update root crontab');
			const applied = run_cli('apply', 'could not apply member pause state');
			if (!applied.ok)
				return { ok: false, error: applied.error };
			const ag_status = adguard_status_from_sync(applied.adguard_sync);
			const listed = build_list(cursor(), current_epoch(), ag_status);
			return {
				ok: true,
				paused_macs: listed.paused_macs,
				flushed_ips: applied.flushed_ips ?? [],
				cron_ok: synced.ok && listed.cron_ok,
				adguard: listed.adguard,
				adguard_sync: applied.adguard_sync ?? null
			};
		}
	}
};

return { 'easywrt.members': methods };
