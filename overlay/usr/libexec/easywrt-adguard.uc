#!/usr/bin/ucode
'use strict';
import * as fs from 'fs';

// Only consume an existing local AdGuard Home log. The checkpoint contains
// counts and file offsets, never DNS answers, client addresses or IDs.
const src = '/tmp/lib/adguardhome/data/querylog.json';
const marker = '/etc/easywrt-activity/enabled';
const dir = '/tmp/easywrt-activity';
const path = dir + '/state.json';
let stopping = false;
signal('TERM', () => { stopping = true; });
signal('INT', () => { stopping = true; });
function active() {
	if (fs.lstat(marker)?.type != 'file') return false;
	return trim(fs.readfile(marker, 32) || '') == 'adguard';
}
if (!active()) exit(0);
fs.mkdir(dir, 0o700);
if (fs.lstat(dir)?.type != 'directory' || fs.stat(dir).uid != fs.stat(marker).uid || !fs.chmod(dir, 0o700)) exit(1);
const storage = '/usr/libexec/easywrt-storage.uc';
const preference = '/etc/easywrt-activity/storage.json';
function storage_ready() { return !!fs.access(storage, 'x'); }
if (fs.access(preference) && storage_ready()) system([storage, 'restore']);
let nextSave = time() + 60;
let state = { since: time(), total: 0, dropped: 0, domains: {}, position: 0 };
try {
	let prev = json(fs.readfile(path, 600000));
	if (type(prev.position) == 'int' && type(prev.domains) == 'object' && type(prev.since) == 'int') state = prev;
} catch (e) {}

// A separate aggregate window avoids mixing totals from older checkpoints
// (which deliberately contain neither blocked queries nor client information).
function resetStats() {
	state.guard = { since: time(), queries: 0, blocked: 0 };
}
if (type(state.guard) != 'object') resetStats();

function domain(name) {
	if (length(name) > 253 || !match(name, /^[a-z0-9.-]+$/) ||
	    match(name, /\.(arpa|lan|local|localhost|localdomain|home|internal|invalid|test|onion)$/)) return false;
	let labels = split(name, '.');
	if (length(labels) < 2 || !match(labels[-1], /^[a-z]/)) return false;
	for (let label in labels)
		if (!length(label) || length(label) > 63 || substr(label, 0, 1) == '-' || substr(label, -1) == '-') return false;
	return true;
}

// Keep short-lived service hints separate from checkpoints and cloud uploads.
let services = {}, hints = {};
try { services = json(fs.readfile('/usr/share/easywrt/activity.json')).services || {}; } catch (e) {}
const hintPath = dir + '/services.json';
const enabledAt = fs.stat(marker).mtime;

// Skip DNS labels without following compression pointers. Only use the answer section.
function skipName(buf, pos) {
	while (pos < length(buf)) {
		let n = ord(buf, pos++);
		if (!n) return pos;
		if (n >= 192) return pos + 1;
		if (n > 63) break;
		pos += n;
	}
	return length(buf);
}

let requests;
try { requests = loadfile('/usr/share/easywrt/device-apps.uc')().writer('requests'); } catch (e) {}
function remember(r, host) {
	if (!r.IP) return;
	let t = match(r.T || '', /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)(\.\d+)?Z$/);
	if (!t) return;
	let at = timegm({ year: +t[1], mon: +t[2], mday: +t[3], hour: +t[4], min: +t[5], sec: +t[6] });
	if (at < enabledAt || at < time() - 86400 || at > time() + 5) return;
	let src = iptoarr(r.IP);
	if (!src) return;
	while (!services[host] && index(host, '.') >= 0) host = substr(host, index(host, '.') + 1);
	let service = services[host];
	let app = service && !match(service[1], /^(infrastructure|advertising|hosting)$/) ? service[0] : null;
	// Only file records carry QT. Buffered answers may repeat across polls.
	if (r.QT && app && requests) requests.add(arrtoip(src), app, at, 1);
	if (!r.Answer || r.QT == 'HTTPS' || at < time() - 600) return;
	function add(addr, ttl) {
		if (!addr || type(ttl) != 'int' || ttl <= 0) return;
		let key = arrtoip(src) + '|' + arrtoip(addr), old = hints[key];
		let until = at + min(600, ttl);
		if (until <= time() || (!old && length(hints) >= 2048)) return;
		let shared = old && old.until > at && old.app != app;
		hints[key] = { app: shared ? null : app, until: max(until, old?.until || 0) };
	}
	if (type(r.Answer) == 'array') {
		for (let a in r.Answer)
			if (a.type == 'A' || a.type == 'AAAA') add(iptoarr(a.value), a.ttl);
		return;
	}
	let buf = b64dec(r.Answer);
	if (length(buf) < 12 || ord(buf, 2) != 129 || (ord(buf, 3) & 15) || ord(buf, 4) || ord(buf, 5) != 1) return;
	let p = skipName(buf, 12) + 4;
	for (let i = 0; i < min(64, ord(buf, 6) * 256 + ord(buf, 7)); i++) {
		p = skipName(buf, p);
		if (p + 10 > length(buf)) break;
		let kind = ord(buf, p + 1), size = ord(buf, p + 8) * 256 + ord(buf, p + 9);
		let ttl = 0;
		for (let j = 4; j < 8; j++) ttl = ttl * 256 + ord(buf, p + j);
		p += 10 + size;
		if (p > length(buf)) break;
		if (!((kind == 1 && size == 4) || (kind == 28 && size == 16)) || ord(buf, p - size - 10)) continue;
		let addr = [];
		for (let j = p - size; j < p; j++) push(addr, ord(buf, j));
		add(addr, ttl);
	}
}

// AdGuard buffers hundreds of queries before flushing. Only the file feeds counters.
let protection = { activityCollector: true }, recent = null, retry = 0;
function refreshHints() {
	if (time() < retry) return;
	try {
		if (type(recent) != 'function') {
			protection.load = loadfile('/usr/share/rpcd/ucode/easywrt-protection.uc');
			recent = protection.load();
		}
		let rows = type(recent) == 'function' ? recent() : null;
		if (type(rows) != 'array') { retry = time() + 60; return; }
		for (let r in rows) {
			if (r.status != 'NOERROR' || !match(r.reason || '', /^NotFiltered/) || type(r.question?.name) != 'string' ||
			    !match(r.question?.type || '', /^(A|AAAA)$/) || type(r.answer) != 'array' ||
			    match(r.client || '', /^(::1|(::ffff:)?127\.)/)) continue;
			let host = lc(replace(r.question.name, /\.$/, ''));
			if (domain(host)) remember({ T: r.time, IP: r.client, Answer: r.answer }, host);
		}
	} catch (e) { retry = time() + 60; }
}

function ingest(line) {
	if (!length(line) || length(line) > 65536) return;
	let r = json(line);
	if (type(r.QH) != 'string' || type(r.QT) != 'string') return;
	// Count all resolver records in the protection widget, not just A/AAAA.
	if (!state.guard.queries && type(r.T) == 'string') {
		let when = match(r.T, /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)(\.[0-9]+)?Z$/);
		if (when) state.guard.since = timegm({ year: +when[1], mon: +when[2], mday: +when[3], hour: +when[4], min: +when[5], sec: +when[6] });
	}
	state.guard.queries++;
	if (r.Result?.IsFiltered) { state.guard.blocked++; return; }
	// Loopback requests include latency targets. Do not suppress the same
	// hostname from a LAN client, or add exceptions to AdGuard's rules.
	if (!match(r.QT, /^(A|AAAA|HTTPS)$/) || match(r.IP || '', /^(::1|(::ffff:)?127\.\d+\.\d+\.\d+)$/)) return;
	let host = lc(replace(r.QH, /\.$/, ''));
	if (!domain(host)) return;
	try { remember(r, host); } catch (e) {}
	if (!state.total && type(r.T) == 'string') {
		let m = match(r.T, /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)(\.[0-9]+)?Z$/);
		if (m) state.since = timegm({ year: +m[1], mon: +m[2], mday: +m[3], hour: +m[4], min: +m[5], sec: +m[6] });
	}
	if (!state.domains[host] && length(state.domains) >= 2000) { state.dropped++; return; }
	state.domains[host] = (state.domains[host] || 0) + 1;
	state.total++;
}

function update() {
	let st = fs.lstat(src);
	state.unavailable = true;
	if (st?.type != 'file') return;
	let f = fs.open(src, 'r');
	if (!f) return;
	state.unavailable = false;
	if (st.inode != state.inode || st.size < state.position) {
		state.inode = st.inode;
		state.position = 0;
	}
	if (fs.access(dir + '/skip')) {
		state.position = st.size;
		fs.unlink(dir + '/skip');
	}
	// Bound a cold start or backlog to 4 MiB. Keep incomplete lines for the next pass.
	let offset = state.position;
	if (st.size - offset > 4194304) { offset = st.size - 4194304; state.partial = true; }
	if (!f.seek(offset)) { f.close(); state.unavailable = true; return; }
	let tail = '', consumed = offset, skip = offset != state.position;
	for (let i = 0; i < 256 && !stopping; i++) {
		let chunk = f.read(16384);
		if (!length(chunk)) break;
		consumed += length(chunk);
		let lines = split(tail + chunk, '\n');
		tail = pop(lines);
		for (let line in lines) {
			if (skip) { skip = false; continue; }
			try { ingest(line); } catch (e) {}
		}
		state.position = consumed - length(tail);
		if (length(tail) > 65536) { skip = true; tail = ''; }
	}
	state.updated = st.mtime;
	f.close();
}
while (!stopping && active()) {
	if (time() - state.since >= 86400 || state.since > time() + 60) {
		if (fs.access('/etc/easywrt-cloud/config.json') && storage_ready()) system([storage, 'seal']);
		state.since = time(); state.total = 0; state.domains = {}; state.dropped = 0; state.partial = false; resetStats();
	}
	for (let k, h in hints) if (h.until <= time()) delete hints[k];
	update();
	if (requests && active()) requests.flush();
	if (active() && !state.unavailable) refreshHints();
	let payload = sprintf('%J', hints);
	fs.unlink(hintPath + '.new');
	if (fs.writefile(hintPath + '.new', payload) == length(payload) && fs.chmod(hintPath + '.new', 0o600) && active())
		fs.rename(hintPath + '.new', hintPath);
	state.ts = time();
	let tmp = path + '.new', data = sprintf('%J', state);
	fs.unlink(tmp);
	if (fs.writefile(tmp, data) == length(data) && fs.chmod(tmp, 0o600) && active()) fs.rename(tmp, path);
	else fs.unlink(tmp);
	if (time() >= nextSave) {
		if (fs.access(preference) && storage_ready()) system([storage, 'checkpoint']);
		nextSave = time() + 3600;
	}
	for (let i = 0; i < 10 && !stopping; i++) sleep(1000);
}
