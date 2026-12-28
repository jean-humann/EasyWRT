'use strict';
import * as fs from 'fs';
import { cloud } from 'cortex.cloud';

// The collector owns state.json. Never copy it wholesale: it also contains
// resolver offsets and local protection statistics. Everything here is volatile.
const dir = '/tmp/easywrt-activity';
const windowFile = dir + '/window.json';
const pending = dir + '/pending.json';
const statusFile = dir + '/sync.json';
const uuid = '/proc/sys/kernel/random/uuid';
const queueMax = 4194304;
const DAY = 86400;

function read(path, limit) {
	try { return json(fs.readfile(path, limit || 600000)); } catch (e) { return null; }
}
function write(path, obj) {
	let tmp = path + '.new', body = sprintf('%J', obj);
	fs.unlink(tmp);
	let f = fs.open(tmp, 'wx', 0o600);
	if (!f) return false;
	let n = f.write(body);
	f.close();
	if (n == length(body) && fs.rename(tmp, path)) return true;
	fs.unlink(tmp);
	return false;
}
function packet(counts, at, scope) {
	if (!counts?.total) return null;
	let window = read(windowFile);
	if (window?.since != counts.since) {
		window = { since: counts.since, id: trim(fs.readfile(uuid) || '') };
		if (!match(window.id, /^[a-f0-9-]{36}$/) || !write(windowFile, window)) die('window');
	}
	let base = { id: window.id, since: counts.since, at, dropped: counts.dropped };
	return scope === 'domains' ? { ...base, domains: counts.domains } :
		{ ...base, scope: 'totals', total: counts.total, domains: {} };
}
function snapshotTotal(s) {
	if (s.scope === 'totals') return s.total;
	let total = 0;
	for (let host, n in s.domains) total += n;
	return total;
}
function totalsOnly(s) {
	if (s.scope === 'totals') return s;
	return { id: s.id, since: s.since, at: s.at, dropped: s.dropped,
		total: snapshotTotal(s), scope: 'totals', domains: {} };
}
function queueSize(list) {
	if (!length(list)) return 2;
	let size = 1;
	for (let s in list) size += length(sprintf('%J', s)) + 1;
	return size;
}
// Oldest entries are dropped first so the outbox stays within 4 MB of RAM.
function prepareQueue(raw, scope, now, key) {
	let list = [];
	let changed = false;
	if (type(raw) == 'object' && raw.key != null && raw.key != key) { raw = null; changed = true; }
	if (type(raw) == 'array') list = raw;
	else if (type(raw) == 'object' && type(raw.snapshot) == 'object') { list = [raw.snapshot]; changed = true; }
	else if (raw != null) changed = true;
	let out = [];
	for (let s in list) {
		if (type(s) != 'object' || type(s.at) != 'int' || now - s.at > 30 * DAY) { changed = true; continue; }
		let next = scope === 'totals' ? totalsOnly(s) : s;
		if (next !== s) changed = true;
		push(out, next);
	}
	let size = queueSize(out);
	while (length(out) && size > queueMax) {
		let removed = shift(out);
		size -= length(sprintf('%J', removed)) + 1;
		if (!length(out)) size = 2;
		changed = true;
	}
	return { list: out, changed };
}
function saveQueue(list) {
	if (!length(list)) {
		if (fs.lstat(pending)) fs.unlink(pending);
		return true;
	}
	return write(pending, list);
}

// Serialized by the preference lock, so an old destination cannot receive a
// new connection's queue. The window ID survives reconnects within this boot.
export function sync(action, counts, key, scope) {
	let st = fs.lstat(dir);
	if (st?.type != 'directory' || st.uid != fs.stat('/etc').uid || st.perm.group_write || st.perm.other_write)
		return action == 'status' ? { lastUpload: null, lastError: null } : { error: 'directory' };
	let status = read(statusFile);
	if (status?.key != key) status = { key, lastUpload: null, lastError: null };
	if (action == 'status') return { lastUpload: status.lastUpload, lastError: status.lastError };
	if (action == 'forget') {
		fs.unlink(statusFile);
		fs.unlink(pending);
		return { ok: true };
	}
	let now = time();
	let queued = prepareQueue(read(pending, queueMax + 600001), scope, now, key);
	let list = queued.list;
	if (action == 'seal') {
		let final = packet(counts, now, scope);
		if (!final) {
			if (queued.changed) saveQueue(list);
			return { ok: true };
		}
		let kept = [];
		for (let s in list) if (s.id != final.id) push(kept, s);
		push(kept, final);
		let size = queueSize(kept);
		while (length(kept) && size > queueMax) {
			let removed = shift(kept);
			size -= length(sprintf('%J', removed)) + 1;
			if (!length(kept)) size = 2;
		}
		return { ok: saveQueue(kept) };
	}
	if (action != 'sync') return { error: 'invalid' };
	if (length(list)) {
		let snapshot = list[0];
		let result = cloud('upload', { snapshot });
		let failed = false;
		if (!result.ok) {
			status.lastError = result.error || 'upload';
			failed = true;
		} else {
			status.lastUpload = now;
			status.lastError = null;
			status.scope = snapshot.scope === 'totals' ? 'totals' : 'domains';
			status.id = snapshot.id;
			status.total = snapshotTotal(snapshot);
			status.dropped = snapshot.dropped;
			shift(list);
		}
		if (queued.changed || result.ok) saveQueue(list);
		write(statusFile, status);
		return { ok: !failed, pending: length(list) > 0, error: status.lastError };
	}
	if (queued.changed) saveQueue(list);
	let snapshot = packet(counts, now, scope);
	if (!snapshot) return { ok: true, idle: true };
	if (status.scope === scope && status.id == snapshot.id && status.total == counts.total && status.dropped == counts.dropped && !status.lastError)
		return { ok: true, idle: true };
	let interval = cloud('status')?.interval || 30;
	let intervalDue = !status.lastUpload || now - status.lastUpload >= interval * 60;
	let early = status.id == snapshot.id && counts.total - (status.total || 0) >= 2000;
	let windowChanged = status.id != snapshot.id || status.scope != scope;
	if (!intervalDue && !early && !windowChanged) return { ok: true, idle: true };
	let result = cloud('upload', { snapshot });
	if (result.ok) {
		status.lastUpload = now;
		status.lastError = null;
		status.scope = scope;
		status.id = snapshot.id;
		status.total = counts.total;
		status.dropped = counts.dropped;
	} else status.lastError = result.error || 'upload';
	write(statusFile, status);
	return { ok: !!result.ok, pending: false, error: status.lastError };
};
