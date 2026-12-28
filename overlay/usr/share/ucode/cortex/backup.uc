// SPDX-License-Identifier: GPL-2.0-only
// cortex.backup: on-router configuration snapshots via sysupgrade -b.
//
// Backups contain router secrets (passwords, SSH keys, VPN keys). Storage is
// strictly root-only (0700 directory, 0600 files), capped to avoid flash wear,
// guarded against recursive sysupgrade inclusion, and written atomically.
'use strict';

import * as fs from 'fs';

export const DEFAULT_DIR = '/etc/easywrt-backups';
export const DEFAULT_SYSUPGRADE = '/sbin/sysupgrade';
export const DEFAULT_SYSUPGRADE_CONF = '/etc/sysupgrade.conf';
export const DEFAULT_KEEP_DIR = '/lib/upgrade/keep.d';
export const MAX_SNAPSHOTS = 5;
export const MIN_FREE_KB = 512;
export const MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024;
export const MAX_NOTE_LEN = 80;
export const MAX_META_BYTES = 4096;

const ID_RE = /^[0-9]{8}-[0-9]{6}(-[0-9a-f]{4})?$/;
const ARCHIVE_RE = /^([0-9]{8}-[0-9]{6}(-[0-9a-f]{4})?)\.tar\.gz$/;

export function valid_id(id) {
	return type(id) == 'string' && index(id, '\0') < 0 && !!match(id, ID_RE);
};

export function clean_note(note) {
	if (type(note) != 'string') return '';
	return substr(trim(replace(note, /[[:cntrl:]]/g, ' ')), 0, MAX_NOTE_LEN);
};

function path_segments(p) {
	if (type(p) != 'string') return [];
	let out = [];
	for (let part in split(p, '/')) {
		if (part == '' || part == '.') continue;
		if (part == '..') {
			if (length(out) > 0) pop(out);
			continue;
		}
		push(out, part);
	}
	return out;
}

function match_bracket(pat, pi, ch) {
	let plen = length(pat);
	let i = pi + 1;
	if (i >= plen) return -1;
	let neg = false;
	if (substr(pat, i, 1) == '!' || substr(pat, i, 1) == '^') {
		neg = true;
		i++;
	}
	let matched = false;
	let first = true;
	let c = ord(ch, 0);
	while (i < plen) {
		let cur = substr(pat, i, 1);
		if (cur == ']' && !first) {
			return (matched != neg) ? i + 1 : -2;
		}
		first = false;
		if (i + 2 < plen && substr(pat, i + 1, 1) == '-' && substr(pat, i + 2, 1) != ']') {
			let lo = ord(pat, i), hi = ord(pat, i + 2);
			if (lo <= hi && c >= lo && c <= hi) matched = true;
			i += 3;
		} else {
			if (ord(pat, i) == c) matched = true;
			i++;
		}
	}
	return -1;
}

function glob_match(pat, text) {
	let pi = 0, si = 0, star_pi = -1, star_si = 0;
	let plen = length(pat), slen = length(text);

	while (si < slen) {
		if (pi < plen && substr(pat, pi, 1) == '*') {
			while (pi < plen && substr(pat, pi, 1) == '*') pi++;
			star_pi = pi - 1;
			star_si = si;
			continue;
		}
		if (pi < plen) {
			let pc = substr(pat, pi, 1);
			if (pc == '?') {
				pi++;
				si++;
				continue;
			}
			if (pc == '[') {
				let next = match_bracket(pat, pi, substr(text, si, 1));
				if (next > 0) {
					pi = next;
					si++;
					continue;
				}
				if (next == -1 && substr(text, si, 1) == '[') {
					pi++;
					si++;
					continue;
				}
			} else if (pc == substr(text, si, 1)) {
				pi++;
				si++;
				continue;
			}
		}
		if (star_pi >= 0) {
			star_si++;
			si = star_si;
			pi = star_pi + 1;
			continue;
		}
		return false;
	}
	while (pi < plen && substr(pat, pi, 1) == '*') pi++;
	return pi == plen;
}

function entry_covers_target(line, target_segs) {
	let entry = trim(line ?? '');
	if (entry == '' || substr(entry, 0, 1) == '#') return false;
	let e_segs = path_segments(entry);
	let n = length(e_segs) < length(target_segs) ? length(e_segs) : length(target_segs);
	for (let i = 0; i < n; i++) {
		if (!glob_match(e_segs[i], target_segs[i])) return false;
	}
	return true;
}

function file_covers_targets(path, target_list) {
	let content = fs.readfile(path, 262144);
	if (content == null) return true;
	for (let line in split(content, '\n')) {
		for (let segs in target_list) {
			if (entry_covers_target(line, segs)) return true;
		}
	}
	return false;
}

export function would_recurse(dir, opts) {
	opts ??= {};
	dir ??= opts.dir ?? DEFAULT_DIR;
	let target_list = [ path_segments(dir) ];
	if (type(fs.realpath) == 'function') {
		let real = fs.realpath(dir);
		if (!real) {
			let rparent = fs.realpath(fs.dirname(dir));
			if (rparent) real = rparent + '/' + fs.basename(dir);
		}
		if (real && real != dir) push(target_list, path_segments(real));
	}

	let conf = opts.sysupgrade_conf ?? DEFAULT_SYSUPGRADE_CONF;
	if (fs.lstat(conf)) {
		if (file_covers_targets(conf, target_list)) return true;
	}

	let keep_dir = opts.keep_dir ?? DEFAULT_KEEP_DIR;
	let kst = fs.lstat(keep_dir);
	if (kst?.type == 'directory') {
		for (let name in fs.lsdir(keep_dir) ?? []) {
			let p = keep_dir + '/' + name;
			let st = fs.stat(p);
			if (!st || st.type != 'file') continue;
			if (file_covers_targets(p, target_list)) return true;
		}
	}
	return false;
};

function df_free_kb(path) {
	if (type(path) != 'string' || !match(path, /^\/[A-Za-z0-9_.\/+-]*$/)) return null;
	let p = fs.popen('df -k ' + path, 'r');
	if (!p) return null;
	let out = p.read('all');
	let rc = p.close();
	if (rc != 0 || type(out) != 'string') return null;
	let lines = split(trim(out), '\n');
	if (length(lines) < 2) return null;
	shift(lines);
	let toks = [];
	for (let line in lines) {
		for (let tok in split(trim(line), /[ \t]+/)) {
			if (tok != '') push(toks, tok);
		}
	}
	if (length(toks) < 4 || !match(toks[3], /^[0-9]+$/)) return null;
	return +toks[3];
}

export function free_space_kb(dir, opts) {
	opts ??= {};
	if (type(opts.free_kb) == 'function') {
		let v = opts.free_kb(dir);
		return type(v) == 'int' && v >= 0 ? v : null;
	}
	if (type(opts.free_kb) == 'int') {
		return opts.free_kb >= 0 ? opts.free_kb : null;
	}
	let probe = fs.lstat(dir) ? dir : fs.dirname(dir);
	if (!probe || !fs.lstat(probe)) probe = '/etc';
	if (type(fs.statvfs) == 'function') {
		let sv = fs.statvfs(probe);
		if (sv) {
			let bytes = sv.freesize != null ? sv.freesize : (sv.bavail * (sv.frsize || sv.bsize || 0));
			if (type(bytes) == 'int' && bytes >= 0) return int(bytes / 1024);
		}
	}
	return df_free_kb(probe);
};

function expected_uid(opts) {
	return type(opts?.uid) == 'int' ? opts.uid : 0;
}

function ensure_dir(dir, uid, create_if_missing) {
	let st = fs.lstat(dir);
	if (!st) {
		if (!create_if_missing) return { ok: true, missing: true };
		if (!fs.mkdir(dir, 0o700)) return { ok: false, error: 'directory' };
		fs.chmod(dir, 0o700);
		st = fs.lstat(dir);
	}
	if (!st || st.type != 'directory' || st.uid != uid) {
		return { ok: false, error: 'directory' };
	}
	if ((st.mode & 0o777) != 0o700) {
		if (!create_if_missing || !fs.chmod(dir, 0o700)) {
			return { ok: false, error: 'directory' };
		}
		st = fs.lstat(dir);
		if (!st || st.type != 'directory' || st.uid != uid || (st.mode & 0o777) != 0o700) {
			return { ok: false, error: 'directory' };
		}
	}
	return { ok: true, missing: false };
}

function read_meta(dir, id, uid, fallback_mtime) {
	let path = dir + '/' + id + '.meta';
	let st = fs.lstat(path);
	let created = fallback_mtime ?? 0;
	let note = '';
	if (st && st.type == 'file' && st.nlink == 1 && st.uid == uid && st.size <= MAX_META_BYTES) {
		try {
			let data = json(fs.readfile(path, MAX_META_BYTES));
			if (type(data) == 'object') {
				if (type(data.created) == 'int' && data.created >= 0) created = data.created;
				if (type(data.note) == 'string') note = clean_note(data.note);
			}
		} catch (e) {}
	}
	return { created, note };
}

function scan_snapshots(dir, uid) {
	let entries = fs.lsdir(dir);
	if (!entries) return [];
	let snaps = [];
	for (let name in entries) {
		let m = match(name, ARCHIVE_RE);
		if (!m) continue;
		let id = m[1];
		let path = dir + '/' + name;
		let st = fs.lstat(path);
		if (!st || st.type != 'file' || st.nlink != 1 || st.uid != uid) continue;
		let meta = read_meta(dir, id, uid, st.mtime);
		push(snaps, {
			id,
			created: meta.created,
			size: st.size,
			note: meta.note
		});
	}
	return snaps;
}

function pick_id(dir, now) {
	let t = gmtime(now);
	let base = sprintf('%04d%02d%02d-%02d%02d%02d', t.year, t.mon, t.mday, t.hour, t.min, t.sec);
	let entries = fs.lsdir(dir) ?? [];
	let base_taken = false;
	let max_seq = 0;
	for (let name in entries) {
		let stem = replace(name, /\.(tar\.gz|meta)$/, '');
		if (stem == base) {
			base_taken = true;
		} else if (substr(stem, 0, length(base) + 1) == base + '-') {
			let sfx = substr(stem, length(base) + 1);
			if (match(sfx, /^[0-9a-f]{4}$/)) {
				let n = hex(sfx);
				if (n > max_seq) max_seq = n;
			}
		}
	}
	if (!base_taken && max_seq == 0) return base;
	if (max_seq >= 0xffff) return null;
	return sprintf('%s-%04x', base, max_seq + 1);
}

function resolve_now(opts) {
	if (type(opts?.now) == 'function') return opts.now();
	if (type(opts?.now) == 'int') return opts.now;
	return time();
}

function build_sysupgrade_argv(opts, tmp_archive) {
	let cmd = opts?.sysupgrade ?? DEFAULT_SYSUPGRADE;
	if (type(cmd) == 'array') {
		if (!length(cmd)) return null;
		return [ ...cmd, '-b', tmp_archive ];
	}
	if (type(cmd) != 'string' || !length(cmd)) return null;
	return [ cmd, '-b', tmp_archive ];
}

export function list(opts) {
	opts ??= {};
	let dir = opts.dir ?? DEFAULT_DIR;
	let uid = expected_uid(opts);
	let max_snapshots = type(opts.max_snapshots) == 'int' && opts.max_snapshots > 0 ? opts.max_snapshots : MAX_SNAPSHOTS;
	let free_kb = free_space_kb(dir, opts);
	let d = ensure_dir(dir, uid, false);
	if (!d.ok) return { ok: false, error: d.error };
	if (d.missing) {
		return { ok: true, snapshots: [], max_snapshots, free_kb };
	}
	let snaps = scan_snapshots(dir, uid);
	sort(snaps, (a, b) => a.id == b.id ? 0 : (a.id > b.id ? -1 : 1));
	return { ok: true, snapshots: snaps, max_snapshots, free_kb };
};

export function create(args, opts) {
	args ??= {};
	opts ??= {};
	let dir = opts.dir ?? DEFAULT_DIR;
	let uid = expected_uid(opts);
	let max_snapshots = type(opts.max_snapshots) == 'int' && opts.max_snapshots > 0 ? opts.max_snapshots : MAX_SNAPSHOTS;
	let min_free_kb = type(opts.min_free_kb) == 'int' && opts.min_free_kb >= 0 ? opts.min_free_kb : MIN_FREE_KB;
	let note = clean_note(args.note);

	if (would_recurse(dir, opts)) {
		return { ok: false, error: 'recursive_config' };
	}

	let d = ensure_dir(dir, uid, true);
	if (!d.ok) return { ok: false, error: d.error };

	let lock = fs.open(dir, 'r');
	if (!lock || !lock.lock('xn')) {
		if (lock) lock.close();
		return { ok: false, error: 'busy' };
	}

	let unlock = () => { lock.close(); };

	let free_kb = free_space_kb(dir, opts);
	if (free_kb == null || free_kb < min_free_kb) {
		unlock();
		return { ok: false, error: 'low_space', free_kb, min_free_kb };
	}

	let now = resolve_now(opts);
	let id = pick_id(dir, now);
	if (!id || !valid_id(id)) {
		unlock();
		return { ok: false, error: 'id_exhausted' };
	}

	let tag = sprintf('%d-%d', time(), clock(true)[1]);
	let tmp_archive = dir + '/.tmp-' + id + '-' + tag + '.tar.gz';
	let tmp_meta = dir + '/.tmp-' + id + '-' + tag + '.meta';
	let final_archive = dir + '/' + id + '.tar.gz';
	let final_meta = dir + '/' + id + '.meta';

	let argv = build_sysupgrade_argv(opts, tmp_archive);
	if (!argv || !fs.access(argv[0], 'x')) {
		unlock();
		return { ok: false, error: 'sysupgrade_missing' };
	}

	// Pre-create tmp_archive with 0600 so secrets are never world-readable.
	let pre = fs.open(tmp_archive, 'wx', 0o600);
	if (!pre) {
		unlock();
		return { ok: false, error: 'create_failed' };
	}
	pre.close();

	let rc = system(argv);
	if (rc !== 0) {
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'sysupgrade_failed', code: rc };
	}

	let st = fs.lstat(tmp_archive);
	if (!st || st.type != 'file' || st.nlink != 1 || st.uid != uid || st.size <= 0) {
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'empty_archive' };
	}
	if (!fs.chmod(tmp_archive, 0o600)) {
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'chmod_failed' };
	}
	st = fs.lstat(tmp_archive);
	if (!st || st.type != 'file' || st.nlink != 1 || st.uid != uid || (st.mode & 0o777) != 0o600 || st.size <= 0) {
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'chmod_failed' };
	}

	let meta_body = sprintf('%J', { created: now, note });
	let mf = fs.open(tmp_meta, 'wx', 0o600);
	if (!mf) {
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'meta_failed' };
	}
	let wrote = mf.write(meta_body);
	let closed = mf.close();
	if (!closed || wrote != length(meta_body) || !fs.chmod(tmp_meta, 0o600)) {
		fs.unlink(tmp_meta);
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'meta_failed' };
	}

	if (!fs.rename(tmp_archive, final_archive)) {
		fs.unlink(tmp_meta);
		fs.unlink(tmp_archive);
		unlock();
		return { ok: false, error: 'rename_failed' };
	}
	if (!fs.rename(tmp_meta, final_meta)) {
		fs.unlink(tmp_meta);
		fs.unlink(final_archive);
		unlock();
		return { ok: false, error: 'rename_failed' };
	}

	// Prune oldest snapshots only after the new snapshot is validated and in place.
	let snaps = scan_snapshots(dir, uid);
	sort(snaps, (a, b) => a.id == b.id ? 0 : (a.id < b.id ? -1 : 1));
	while (length(snaps) > max_snapshots) {
		let old = shift(snaps);
		if (old.id == id) continue;
		fs.unlink(dir + '/' + old.id + '.tar.gz');
		fs.unlink(dir + '/' + old.id + '.meta');
	}

	unlock();
	return {
		ok: true,
		snapshot: {
			id,
			created: now,
			size: st.size,
			note
		}
	};
};

export function download(args, opts) {
	args ??= {};
	opts ??= {};
	let id = args.id;
	if (!valid_id(id)) return { ok: false, error: 'invalid_id' };

	let dir = opts.dir ?? DEFAULT_DIR;
	let uid = expected_uid(opts);
	let max_bytes = type(opts.max_download_bytes) == 'int' && opts.max_download_bytes > 0
		? opts.max_download_bytes : MAX_DOWNLOAD_BYTES;

	let d = ensure_dir(dir, uid, false);
	if (!d.ok) return { ok: false, error: d.error };
	if (d.missing) return { ok: false, error: 'not_found' };

	let path = dir + '/' + id + '.tar.gz';
	let st = fs.lstat(path);
	if (!st) return { ok: false, error: 'not_found' };
	if (st.type != 'file' || st.nlink != 1 || st.uid != uid || (st.mode & 0o077) != 0) {
		return { ok: false, error: 'invalid_file' };
	}
	if (st.size <= 0) return { ok: false, error: 'invalid_file' };
	if (st.size > max_bytes) return { ok: false, error: 'too_large', max_bytes };

	let raw = fs.readfile(path, max_bytes + 1);
	if (raw == null || length(raw) != st.size || length(raw) > max_bytes) {
		return { ok: false, error: 'read_failed' };
	}

	return {
		ok: true,
		filename: 'backup-' + id + '.tar.gz',
		data_b64: b64enc(raw)
	};
};

export function remove(args, opts) {
	args ??= {};
	opts ??= {};
	let id = args.id;
	if (!valid_id(id)) return { ok: false, error: 'invalid_id' };

	let dir = opts.dir ?? DEFAULT_DIR;
	let uid = expected_uid(opts);
	let d = ensure_dir(dir, uid, false);
	if (!d.ok) return { ok: false, error: d.error };
	if (d.missing) return { ok: false, error: 'not_found' };

	let lock = fs.open(dir, 'r');
	if (!lock || !lock.lock('xn')) {
		if (lock) lock.close();
		return { ok: false, error: 'busy' };
	}

	let path = dir + '/' + id + '.tar.gz';
	let st = fs.lstat(path);
	if (!st) {
		lock.close();
		return { ok: false, error: 'not_found' };
	}
	if (st.type != 'file' || st.uid != uid) {
		lock.close();
		return { ok: false, error: 'invalid_file' };
	}
	if (!fs.unlink(path)) {
		lock.close();
		return { ok: false, error: 'delete_failed' };
	}
	let meta_path = dir + '/' + id + '.meta';
	if (fs.lstat(meta_path)?.type == 'file') {
		fs.unlink(meta_path);
	}
	lock.close();
	return { ok: true };
};
