import * as fs from 'fs';

const DIR = '/etc/easywrt-cloud';
const FILE = DIR + '/config.json';
const CURL = '/usr/bin/curl';
const DAY = 86400;
const TOTALS_MARKER = '{"scope":"totals"}';
const USAGE_TABLE = "CREATE TABLE IF NOT EXISTS usage (period TEXT NOT NULL CHECK (period GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'), segment TEXT NOT NULL, at INTEGER NOT NULL, rx INTEGER NOT NULL CHECK (rx >= 0), tx INTEGER NOT NULL CHECK (tx >= 0), PRIMARY KEY (period, segment)) STRICT";
const SCHEMA = [
	"CREATE TABLE IF NOT EXISTS snapshots (id TEXT PRIMARY KEY NOT NULL, since INTEGER NOT NULL, at INTEGER NOT NULL CHECK (at >= since), domains TEXT NOT NULL CHECK (json_type(domains) = 'object'), total INTEGER NOT NULL CHECK (total >= 0), dropped INTEGER NOT NULL CHECK (dropped >= 0), archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1))) STRICT",
	"CREATE INDEX IF NOT EXISTS snapshots_at ON snapshots(at)",
	"CREATE INDEX IF NOT EXISTS pending ON snapshots(at) WHERE archived = 0",
	USAGE_TABLE
];
const USAGE_UPSERT = "INSERT INTO usage(period, segment, at, rx, tx) VALUES (?, ?, ?, ?, ?) ON CONFLICT(period, segment) DO UPDATE SET at=excluded.at, rx=excluded.rx, tx=excluded.tx WHERE excluded.at > usage.at";
const UPSERT = "INSERT INTO snapshots(id, since, at, domains, total, dropped) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET since=excluded.since, at=excluded.at, domains=excluded.domains, total=excluded.total, dropped=excluded.dropped, archived=0 WHERE excluded.at > snapshots.at OR (excluded.at = snapshots.at AND (excluded.total > snapshots.total OR (excluded.total = snapshots.total AND excluded.domains = '" + TOTALS_MARKER + "' AND excluded.domains != snapshots.domains)))";

function interval_ok(n) {
	return type(n) == 'int' && (n == 1 || n == 5 || n == 15 || n == 30 || n == 60);
}

function provider(c) {
	return c?.provider == null ? 'cloudflare' : c.provider;
}

function turso_url(u) {
	if (type(u) != 'string' || index(u, '\x00') >= 0 || index(u, '\n') >= 0) return null;
	let host;
	if (substr(u, 0, 9) == 'libsql://') host = substr(u, 9);
	else if (substr(u, 0, 8) == 'https://') host = substr(u, 8);
	else return null;
	if (length(host) > 253 || !match(host, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9-]+)*\.turso\.io$/)) return null;
	return 'https://' + host;
}

function credentials(c) {
	if (type(c) != 'object') return false;
	if (c.interval != null && !interval_ok(c.interval)) return false;
	let p = provider(c);
	if (p == 'cloudflare') {
		return type(c.origin) == 'string' &&
			index(c.origin, '\x00') < 0 && index(c.origin, '\n') < 0 && length(c.origin) <= 147 &&
			match(c.origin, /^https:\/\/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev$/) &&
			type(c.token) == 'string' && length(c.token) == 64 && match(c.token, /^[0-9a-f]{64}$/);
	}
	if (p == 'turso') {
		return turso_url(c.url) != null &&
			type(c.token) == 'string' && length(c.token) <= 2048 &&
			index(c.token, '\x00') < 0 && index(c.token, '\n') < 0 &&
			match(c.token, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
	}
	return false;
}

function normalized(c) {
	let p = provider(c);
	let out = { provider: p, token: c.token, interval: exists(c, 'interval') ? c.interval : 5 };
	if (p == 'turso') out.url = turso_url(c.url);
	else out.origin = c.origin;
	return out;
}

function decode(path, limit) {
	if (fs.stat(path)?.size > limit) return null;
	try { return json(fs.readfile(path, limit)); } catch (e) { return null; }
}

function private_dir() {
	let st = fs.lstat(DIR);
	return st?.type == 'directory' && st.uid == 0 && st.mode == 0o700;
}

function load_config() {
	if (!private_dir()) return null;
	let st = fs.lstat(FILE);
	if (st?.type != 'file' || st.uid != 0 || st.mode != 0o600) return null;
	let c = decode(FILE, 4096);
	return credentials(c) ? normalized(c) : null;
}

function write_private(path, data) {
	let f = fs.open(path, 'wx', 0o600);
	if (!f) return false;
	let n = f.write(data);
	let closed = f.close();
	return closed && n == length(data);
}

function save(c, id) {
	if (!private_dir() && (!fs.mkdir(DIR, 0o700) || !private_dir())) return false;
	let tmp = FILE + '.' + id;
	if (write_private(tmp, sprintf('%J', normalized(c))) && fs.rename(tmp, FILE)) return true;
	fs.unlink(tmp);
	return false;
}

const PERIOD = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const UUID = /^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$/;

/* fixed commands only; no uci module, so the host tests need just fs */
function uci_get(opt) {
	let p = fs.popen("uci -q get 'nlbwmon.@nlbwmon[0]." + opt + "' 2>/dev/null", 'r');
	if (!p) return null;
	let v = trim(p.read('all') || '');
	p.close();
	return length(v) ? v : null;
}

function cursor_nlbwmon() {
	if (!fs.access('/etc/config/nlbwmon')) return null;
	return { interval: uci_get('database_interval') ?? '1', dir: uci_get('database_directory') ?? '/var/lib/nlbwmon' };
}

function count_ok(n) {
	return type(n) == 'int' && n >= 0 && n <= 9007199254740991;
}

function history(r, days) {
	let bad = { error: 'invalid_response' };
	if (type(r) != 'object' || type(r.days) != 'int' || r.days != days ||
	    !count_ok(r.windows) || !count_ok(r.total) || !count_ok(r.dropped) ||
	    type(r.domains) != 'array' || length(r.domains) > 2000) return bad;
	let domains = [];
	for (let d in r.domains) {
		if (type(d) != 'object' || !count_ok(d.queries) || !d.queries ||
		    type(d.name) != 'string' || length(d.name) > 253 || index(d.name, '\x00') >= 0 || index(d.name, '\n') >= 0 ||
		    !match(d.name, /^[a-z0-9.-]+\.[a-z][a-z0-9-]*$/)) return bad;
		for (let label in split(d.name, '.'))
			if (!length(label) || length(label) > 63 || substr(label, 0, 1) == '-' || substr(label, -1) == '-') return bad;
		push(domains, { name: d.name, queries: d.queries });
	}
	return { days, windows: r.windows, total: r.total, dropped: r.dropped, domains };
}

function host_valid(host) {
	if (type(host) != 'string' || length(host) > 253 || !match(host, /^[a-z0-9.-]+\.[a-z][a-z0-9-]*$/)) return false;
	for (let label in split(host, '.'))
		if (!length(label) || length(label) > 63 || substr(label, 0, 1) == '-' || substr(label, -1) == '-') return false;
	return true;
}

// Mirror the Worker's snapshot validation so only valid rows reach Turso.
function snapshot_row(s, now) {
	if (type(s) != 'object') return null;
	let id = s.id, since = s.since, at = s.at, dropped = s.dropped, domains = s.domains;
	if (type(id) != 'string' || !match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)) return null;
	if (!count_ok(since) || !count_ok(at) || since > at || at < now - 30 * DAY || at > now + 300) return null;
	if (!count_ok(dropped) || type(domains) != 'object') return null;
	if (length(keys(domains)) > 2000) return null;
	let scope = s.scope == null ? 'domains' : s.scope;
	let total = 0, count = 0;
	if (scope == 'totals') {
		if (length(keys(domains)) || length(keys(s)) != 7 || !count_ok(s.total)) return null;
		total = s.total;
	} else if (scope == 'domains') {
		if (length(keys(s)) != (exists(s, 'scope') ? 6 : 5)) return null;
		for (let name, n in domains) {
			if (!host_valid(name) || !count_ok(n) || n <= 0) return null;
			total += n;
			if (!count_ok(total)) return null;
		}
	} else return null;
	return {
		id: lc(id), since, at, dropped, total,
		domains: scope == 'totals' ? TOTALS_MARKER : sprintf('%J', domains)
	};
}

function text_arg(v) { return { type: 'text', value: v }; }
function int_arg(v) { return { type: 'integer', value: sprintf('%d', v) }; }
function stmt(sql, args) {
	let out = { type: 'execute', stmt: { sql } };
	if (args) out.stmt.args = args;
	return out;
}
function pipeline(list) {
	push(list, { type: 'close' });
	return sprintf('%J', { requests: list });
}

function turso_connect_body() {
	let req = [];
	for (let sql in SCHEMA) push(req, stmt(sql));
	push(req, stmt('SELECT count(*) AS windows FROM snapshots'));
	return pipeline(req);
}

function results_ok(reply, expected) {
	if (type(reply) != 'object' || type(reply.results) != 'array' || length(reply.results) != expected) return false;
	for (let i = 0; i < expected; i++) {
		let r = reply.results[i];
		if (type(r) != 'object' || r.type != 'ok' || type(r.response) != 'object') return false;
		if (i == expected - 1) {
			if (r.response.type != 'close') return false;
		} else if (r.response.type != 'execute' || type(r.response.result) != 'object') return false;
	}
	return true;
}

function cell_int(c) {
	if (type(c) != 'object' || c.type != 'integer') return null;
	if (type(c.value) == 'int') return count_ok(c.value) ? c.value : null;
	if (type(c.value) != 'string' || !match(c.value, /^[0-9]+$/)) return null;
	let n = int(c.value);
	return count_ok(n) ? n : null;
}

function cell_text(c) {
	return type(c) == 'object' && c.type == 'text' && type(c.value) == 'string' ? c.value : null;
}

function turso_connect_ok(reply) {
	if (!results_ok(reply, 6)) return { error: 'invalid_response' };
	let rows = reply.results[4].response.result.rows;
	if (type(rows) != 'array' || length(rows) != 1 || type(rows[0]) != 'array' ||
	    length(rows[0]) < 1 || cell_int(rows[0][0]) == null) return { error: 'invalid_response' };
	return { ok: true };
}

function turso_upload_body(row, now) {
	let req = [
		stmt(UPSERT, [
			text_arg(row.id), int_arg(row.since), int_arg(row.at), text_arg(row.domains),
			int_arg(row.total), int_arg(row.dropped)
		]),
		stmt('DELETE FROM snapshots WHERE at < ?', [int_arg(now - 365 * DAY)])
	];
	return pipeline(req);
}

function turso_upload_ok(reply) {
	return results_ok(reply, 3) ? { ok: true } : { error: 'invalid_response' };
}

function turso_history_body(days, now) {
	let cutoff = now - days * DAY;
	let req = [
		stmt('SELECT count(*) AS windows, coalesce(sum(total),0) AS total, coalesce(sum(dropped),0) AS dropped FROM snapshots WHERE at >= ?', [int_arg(cutoff)]),
		stmt("SELECT j.key AS name, sum(j.value) AS queries FROM snapshots s, json_each(s.domains) j WHERE s.at >= ? AND j.type = 'integer' GROUP BY j.key ORDER BY queries DESC, name LIMIT 50", [int_arg(cutoff)])
	];
	return pipeline(req);
}

function turso_usage_put_body(u, now) {
	let req = [
		stmt(USAGE_TABLE),
		stmt(USAGE_UPSERT, [
			text_arg(u.period), text_arg(u.segment), int_arg(u.at), int_arg(u.rx), int_arg(u.tx)
		]),
		stmt('DELETE FROM usage WHERE at < ?', [int_arg(now - 400 * DAY)])
	];
	return pipeline(req);
}

function turso_usage_put_ok(reply) {
	return results_ok(reply, 4) ? { ok: true } : { error: 'invalid_response' };
}

function turso_usage_get_body(period, exclude) {
	return pipeline([
		stmt('SELECT count(*), coalesce(sum(rx),0), coalesce(sum(tx),0) FROM usage WHERE period = ? AND segment != ?',
			[text_arg(period), text_arg(exclude)])
	]);
}

function turso_usage_get(reply, period) {
	if (!results_ok(reply, 2)) return { error: 'invalid_response' };
	let rows = reply.results[0].response.result.rows;
	if (type(rows) != 'array' || length(rows) != 1 || type(rows[0]) != 'array' || length(rows[0]) < 3)
		return { error: 'invalid_response' };
	let segments = cell_int(rows[0][0]), rx = cell_int(rows[0][1]), tx = cell_int(rows[0][2]);
	if (segments == null || rx == null || tx == null) return { error: 'invalid_response' };
	return { period, segments, rx, tx };
}

function usage_reply(reply, period) {
	return type(reply) == 'object' && reply.period == period && count_ok(reply.segments) &&
		count_ok(reply.rx) && count_ok(reply.tx)
		? { period: reply.period, segments: reply.segments, rx: reply.rx, tx: reply.tx } : { error: 'invalid_response' };
}

function turso_history(reply, days) {
	let bad = { error: 'invalid_response' };
	if (!results_ok(reply, 3)) return bad;
	let summary = reply.results[0].response.result;
	let hosts = reply.results[1].response.result;
	if (type(summary.rows) != 'array' || length(summary.rows) != 1) return bad;
	let row = summary.rows[0];
	if (type(row) != 'array' || length(row) < 3) return bad;
	let windows = cell_int(row[0]), total = cell_int(row[1]), dropped = cell_int(row[2]);
	if (windows == null || total == null || dropped == null) return bad;
	if (type(hosts.rows) != 'array') return bad;
	let domains = [];
	for (let r in hosts.rows) {
		if (type(r) != 'array' || length(r) < 2) return bad;
		let name = cell_text(r[0]), queries = cell_int(r[1]);
		if (name == null || queries == null) return bad;
		push(domains, { name, queries });
	}
	return history({ days, windows, total, dropped, domains }, days);
}

// Only fixed options, a random RAM path and a validated URL reach the shell.
function request(tmp, c, method, path, body) {
	let cfg = 'header = "Authorization: Bearer ' + c.token + '"\n';
	if (!write_private(tmp + '/auth', cfg) || (body && !write_private(tmp + '/body', body)))
		return { error: 'storage' };
	let origin = c.provider == 'turso' ? c.url : c.origin;
	let cmd = CURL + " -q --silent --proto '=https' --max-redirs 0 --connect-timeout 4 --max-time " + (body ? '20' : '4') +
		" --noproxy '*' --max-filesize 600000 --config " + tmp + '/auth' +
		(body ? " -X " + method + " -H 'Content-Type: application/json' --data-binary @" + tmp + '/body' : '') +
		" -o " + tmp + "/reply -w '%{http_code}' '" + origin + path + "' 2>/dev/null";
	let p = fs.popen(cmd, 'r');
	if (!p) return { error: 'transport' };
	let status = p.read(4);
	if (p.close() != 0) return { error: 'transport' };
	if (status == '401' || status == '403') return { error: 'unauthorized' };
	if (status == '400' || status == '413') return { error: 'rejected' };
	if (!match(status, /^2[0-9]{2}$/)) return { error: 'http' };
	return { ok: true };
}

export function cloud(action, args) {
	let c = load_config(), curl = !!fs.access(CURL, 'x');
	if (action == 'status') return {
		configured: !!c, provider: c?.provider || 'cloudflare', interval: c?.interval || 30,
		origin: c?.origin || '', url: c?.url || '', curl
	};
	if (action == 'disconnect') {
		if (!fs.lstat(DIR) || (private_dir() && (!fs.lstat(FILE) || fs.unlink(FILE)))) return { ok: true };
		return { error: 'storage' };
	}
	if (action == 'interval') {
		if (!c) return { error: 'not_configured' };
		if (!interval_ok(args?.interval)) return { error: 'invalid_interval' };
		let id = trim(fs.readfile('/proc/sys/kernel/random/uuid') || '');
		if (!match(id, /^[0-9a-f-]{36}$/)) return { error: 'storage' };
		return save({ ...c, interval: args.interval }, id) ? { ok: true } : { error: 'storage' };
	}
	let path, body, method = 'GET', days = args?.days;
	if (action == 'connect') {
		if (args?.interval != null && !interval_ok(args.interval)) return { error: 'invalid_interval' };
		if (!credentials(args)) return { error: 'invalid_credentials' };
		c = normalized({ ...args, interval: args?.interval == null ? 30 : args.interval });
		if (c.provider == 'turso') {
			path = '/v2/pipeline';
			body = turso_connect_body();
			method = 'POST';
		} else path = '/v1/status';
	} else if (action == 'upload') {
		if (type(args?.snapshot) != 'object') return { error: 'invalid_snapshot' };
		let raw = sprintf('%J', args.snapshot);
		if (length(raw) > 600000) return { error: 'too_large' };
		if (c?.provider == 'turso') {
			let row = snapshot_row(args.snapshot, time());
			if (!row) return { error: 'invalid_snapshot' };
			body = turso_upload_body(row, time());
			path = '/v2/pipeline';
			method = 'POST';
		} else {
			body = raw;
			path = '/v1/snapshots';
			method = 'PUT';
		}
	} else if (action == 'history') {
		if (type(days) != 'int' || (days != 1 && days != 7 && days != 30 && days != 90 && days != 365)) return { error: 'invalid_days' };
		if (c?.provider == 'turso') {
			body = turso_history_body(days, time());
			path = '/v2/pipeline';
			method = 'POST';
		} else path = '/v1/history?days=' + days;
	} else if (action == 'usage_put') {
		let u = args?.usage;
		if (type(u) != 'object' || !match(u.period || '', PERIOD) || !match(u.segment || '', UUID) ||
		    !count_ok(u.rx) || !count_ok(u.tx) || !count_ok(u.at)) return { error: 'invalid_usage' };
		if (c?.provider == 'turso') {
			body = turso_usage_put_body(u, time());
			path = '/v2/pipeline';
			method = 'POST';
		} else {
			body = sprintf('%J', { period: u.period, segment: u.segment, at: u.at, rx: u.rx, tx: u.tx });
			path = '/v1/usage';
			method = 'PUT';
		}
	} else if (action == 'usage_get') {
		if (!match(args?.period || '', PERIOD) || !match(args?.exclude || '', UUID)) return { error: 'invalid_usage' };
		if (c?.provider == 'turso') {
			body = turso_usage_get_body(args.period, args.exclude);
			path = '/v2/pipeline';
			method = 'POST';
		} else path = '/v1/usage?period=' + args.period + '&exclude=' + args.exclude;
	} else return { error: 'invalid_action' };
	if (!c) return { error: 'not_configured' };
	if (!curl) return { error: 'curl_missing' };
	let id = trim(fs.readfile('/proc/sys/kernel/random/uuid') || '');
	let tmp = '/tmp/easywrt-cloud-' + id;
	if (!match(id, /^[0-9a-f-]{36}$/) || !fs.mkdir(tmp, 0o700)) return { error: 'storage' };
	let result = request(tmp, c, method, path, body);
	if (result.ok) {
		let reply = decode(tmp + '/reply', 600000);
		if (action == 'history') result = c.provider == 'turso' ? turso_history(reply, days) : history(reply, days);
		else if (action == 'usage_get') result = c.provider == 'turso' ? turso_usage_get(reply, args.period) : usage_reply(reply, args.period);
		else if (action == 'usage_put') result = c.provider == 'turso' ? turso_usage_put_ok(reply) :
			(type(reply) == 'object' && reply.ok === true ? { ok: true } : { error: 'invalid_response' });
		else if (action == 'connect') result = c.provider == 'turso' ? turso_connect_ok(reply) :
			(type(reply) == 'object' && reply.ok === true ? { ok: true } : { error: 'invalid_response' });
		else result = c.provider == 'turso' ? turso_upload_ok(reply) :
			(type(reply) == 'object' && reply.ok === true ? { ok: true } : { error: 'invalid_response' });
	}
	for (let file in ['auth', 'body', 'reply']) fs.unlink(tmp + '/' + file);
	fs.rmdir(tmp);
	if (result.ok && action == 'connect' && !save(c, id)) return { error: 'storage' };
	return result;
};

/*
 * Data usage (nlbwmon) upload. Each counting segment (a boot, or a counter
 * reset) uploads its own totals for the accounting period; the cloud adds
 * the segments up. A database kept on storage already includes earlier
 * boots, so its segment starts from the counts it had at boot.
 */
const NLBW = '/usr/sbin/nlbw';
const USAGE_STATE = '/tmp/easywrt-cloud-usage.json';

function day(ts) {
	let t = localtime(ts);
	return sprintf('%04d-%02d-%02d', t.year, t.mon, t.mday);
}

/* the start of the nlbwmon accounting period, as its database_interval sets it */
function usage_period(interval, now) {
	let t = localtime(now), m;
	if ((m = match(interval ?? '1', /^(-?[0-9]+)$/))) {
		let d = +m[1];
		if (d == 0 || d > 31 || d < -31) return null;
		let at = (y, mon) => timelocal({ year: y, mon: d > 0 ? mon : mon + 1, mday: d > 0 ? d : d + 1, hour: 0, min: 0, sec: 0 });
		let start = at(t.year, t.mon);
		if (start > now) start = at(t.year, t.mon - 1);
		return day(start);
	}
	if ((m = match(interval, /^([0-9]{4})-([0-9]{2})-([0-9]{2})\/([0-9]+)$/)) && +m[4] > 0) {
		let base = timelocal({ year: +m[1], mon: +m[2], mday: +m[3], hour: 0, min: 0, sec: 0 }), step = +m[4] * 86400;
		if (base > now) return null;
		return day(base + int((now - base) / step) * step);
	}
	return null;
}

function usage_totals() {
	if (!fs.access(NLBW, 'x')) return null;
	let p = fs.popen(NLBW + ' -c json -g mac 2>/dev/null', 'r');
	if (!p) return null;
	let out = p.read('all');
	p.close();
	let doc;
	try { doc = json(out); } catch (e) { return null; }
	let cols = doc?.columns, rx = index(cols, 'rx_bytes'), tx = index(cols, 'tx_bytes');
	if (type(doc?.data) != 'array' || rx < 0 || tx < 0) return null;
	let sum = { rx: 0, tx: 0 };
	for (let row in doc.data) {
		if (!count_ok(row?.[rx]) || !count_ok(row?.[tx])) return null;
		sum.rx += row[rx];
		sum.tx += row[tx];
	}
	return sum;
}

function usage_state() {
	let st = decode(USAGE_STATE, 1024);
	return type(st) == 'object' && match(st.segment || '', UUID) && match(st.period || '', PERIOD) &&
		count_ok(st.base_rx) && count_ok(st.base_tx) && count_ok(st.last_rx) && count_ok(st.last_tx) &&
		count_ok(st.last_upload) ? st : null;
}

function save_usage_state(st) {
	let tmp = USAGE_STATE + '.' + fs.readfile('/proc/sys/kernel/random/uuid', 36);
	if (write_private(tmp, sprintf('%J', st)) && fs.rename(tmp, USAGE_STATE)) return true;
	fs.unlink(tmp);
	return false;
}

export function usage_sync(now) {
	now ??= time();
	let c = load_config();
	if (!c) return { idle: true };
	let u = cursor_nlbwmon();
	let period = u ? usage_period(u.interval, now) : null;
	let cur = period ? usage_totals() : null;
	if (!cur) return { idle: true };
	/* only the stock RAM paths; a USB drive can be mounted under /tmp */
	let ram = !!match(u.dir, /^\/(var|tmp)\/lib\/nlbwmon\/?$/);
	let st = usage_state();
	let fresh = !st, changed = false;
	/* new boot or first upload, new period, or counters that went back (a reset) */
	if (fresh || st.period != period || cur.rx < st.last_rx || cur.tx < st.last_tx) {
		let zero = ram && (fresh || st.period == period);
		st = { segment: trim(fs.readfile('/proc/sys/kernel/random/uuid', 36) || ''), period,
			base_rx: zero ? 0 : cur.rx, base_tx: zero ? 0 : cur.tx, last_upload: 0 };
		if (!match(st.segment, UUID)) return { error: 'storage' };
		changed = true;
	}
	st.last_rx = cur.rx;
	st.last_tx = cur.tx;
	let due = changed || st.last_upload > now || now - st.last_upload >= c.interval * 60;
	if (!due) return save_usage_state(st) ? { idle: true } : { error: 'storage' };
	if (!save_usage_state(st)) return { error: 'storage' };
	let r = cloud('usage_put', { usage: { period, segment: st.segment, at: now,
		rx: cur.rx - st.base_rx, tx: cur.tx - st.base_tx } });
	if (r.ok) {
		st.last_upload = now;
		if (!save_usage_state(st)) return { error: 'storage' };
	}
	return r;
};

/* bytes this period from earlier segments that the local counters no longer include */
export function usage_extra() {
	let st = usage_state();
	if (!st) return { error: 'not_ready' };
	let r = cloud('usage_get', { period: st.period, exclude: st.segment });
	if (!r.ok && r.error) return r;
	let extra = r.rx + r.tx - st.base_rx - st.base_tx;
	return { period: st.period, segments: r.segments, extra: extra > 0 ? extra : 0 };
};
