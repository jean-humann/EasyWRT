// SPDX-License-Identifier: GPL-2.0-only
// rpcd ucode plugin: object "easywrt.wifi", local Wi-Fi pause schedules.
//
//   schedules                                     -> { schedules: [...], cron_ok }
//   set_schedule    { ssid, enabled, days, pause_start, pause_end }
//                                                 -> { ok, schedule, schedules, cron_ok }
//                                                  | { ok: false, error, field? }
//   delete_schedule { ssid }                      -> { ok, deleted, schedules, cron_ok }
//                                                  | { ok: false, error, field? }
'use strict';

import { access, popen, readfile, writefile } from 'fs';
import { cursor } from 'uci';
import * as ws from 'cortex.wifischedule';

const CONF = ws.CONF;
const CONFIG = '/etc/config/easywrt-wifi';
const CLI = '/usr/sbin/easywrt-wifi-schedule';
const CRON_INIT = '/etc/init.d/cron';
const CRONTAB = ws.CRONTAB;

function list_schedules(c) {
	const out = [];
	const seen = {};

	c.foreach(CONF, 'schedule', (s) => {
		const v = ws.check_schedule(s);

		if (v.error || seen[v.ssid])
			return;

		seen[v.ssid] = true;
		push(out, { ...v, paused: ws.is_paused(v) });
	});

	return out;
}

function cron_ok(list) {
	if (!access(CRON_INIT, 'x'))
		return false;

	const active = length(filter(list, (s) => s.enabled)) > 0;

	if (!active)
		return true;

	const text = readfile(CRONTAB) ?? '';

	if (index(text, ws.TAG) < 0)
		return false;

	return system(`${CRON_INIT} running >/dev/null 2>&1`) == 0;
}

function run_sync() {
	if (!access(CLI, 'x'))
		return { ok: false, error: 'schedule helper is unavailable' };

	const p = popen(`${CLI} sync`);
	const out = p ? p.read('all') : '';
	const rc = p ? p.close() : 1;

	let parsed = null;

	try { parsed = json(out); } catch (e) { parsed = null; }

	if (rc != 0 || (type(parsed) == 'object' && parsed.ok === false))
		return { ok: false, error: parsed?.error ?? 'could not update root crontab' };

	return { ok: true };
}

function ensure_config() {
	if (!access(CONFIG, 'r'))
		writefile(CONFIG, '');
}

const methods = {
	schedules: {
		call: function() {
			const c = cursor();
			const list = list_schedules(c);

			return {
				schedules: list,
				cron_ok: cron_ok(list)
			};
		}
	},

	set_schedule: {
		args: { ssid: '', enabled: false, days: [], pause_start: '', pause_end: '' },
		call: function(req) {
			const a = req.args && type(req.args) == 'object' ? req.args : {};
			const v = ws.check_schedule({
				ssid: a.ssid,
				enabled: a.enabled,
				days: a.days,
				pause_start: a.pause_start,
				pause_end: a.pause_end
			});

			if (v.error)
				return { ok: false, error: v.message, field: v.error };

			ensure_config();

			const c = cursor();
			const existing = [];
			const used_ids = {};
			let distinct = 0;
			const seen = {};

			c.foreach(CONF, 'schedule', (s) => {
				used_ids[s['.name']] = true;

				if (s.ssid == v.ssid)
					push(existing, s['.name']);
				else if (s.ssid && !seen[s.ssid]) {
					seen[s.ssid] = true;
					distinct++;
				}
			});

			if (!length(existing) && distinct >= ws.MAX_SCHEDULES)
				return { ok: false, error: `at most ${ws.MAX_SCHEDULES} Wi-Fi schedules are supported` };

			let sid = length(existing) ? existing[0] : ws.section_id(v.ssid);

			if (!length(existing) && used_ids[sid]) {
				for (let n = 2; ; n++) {
					const cand = `${sid}_${n}`;

					if (!used_ids[cand]) {
						sid = cand;
						break;
					}
				}
			}

			for (let i = 1; i < length(existing); i++)
				c.delete(CONF, existing[i]);

			c.set(CONF, sid, 'schedule');
			c.set(CONF, sid, 'ssid', v.ssid);
			c.set(CONF, sid, 'enabled', v.enabled ? '1' : '0');
			c.set(CONF, sid, 'days', join(' ', v.days));
			c.set(CONF, sid, 'pause_start', v.pause_start);
			c.set(CONF, sid, 'pause_end', v.pause_end);

			if (!c.commit(CONF))
				return { ok: false, error: 'could not save Wi-Fi schedule' };

			const synced = run_sync();

			if (!synced.ok)
				return { ok: false, error: synced.error };

			const c2 = cursor();
			const list = list_schedules(c2);

			return {
				ok: true,
				schedule: { ...v, paused: ws.is_paused(v) },
				schedules: list,
				cron_ok: cron_ok(list)
			};
		}
	},

	delete_schedule: {
		args: { ssid: '' },
		call: function(req) {
			const a = req.args && type(req.args) == 'object' ? req.args : {};

			if (!ws.valid_ssid(a.ssid))
				return { ok: false, error: 'ssid must be 1 to 32 bytes without control characters', field: 'ssid' };

			const c = cursor();
			const matches = [];

			c.foreach(CONF, 'schedule', (s) => {
				if (s.ssid == a.ssid)
					push(matches, s['.name']);
			});

			if (length(matches)) {
				for (let sid in matches)
					c.delete(CONF, sid);

				if (!c.commit(CONF))
					return { ok: false, error: 'could not remove Wi-Fi schedule' };

				const synced = run_sync();

				if (!synced.ok)
					return { ok: false, error: synced.error };
			}

			const c2 = cursor();
			const list = list_schedules(c2);

			return {
				ok: true,
				deleted: length(matches) > 0,
				schedules: list,
				cron_ok: cron_ok(list)
			};
		}
	}
};

return { 'easywrt.wifi': methods };
