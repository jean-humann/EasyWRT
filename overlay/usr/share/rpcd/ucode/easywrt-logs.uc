// Fixed, argument-free system log reads for read-only sessions.
// `read` is the raw log for administrators; `events` redacts common secrets
// before returning lines to monitoring users.
'use strict';
import { popen } from 'fs';

const MAX_BYTES = 262144;
const MAX_LINES = 5000;
const MAX_EVENT_LINES = 1000;
const MAX_LINE = 2048;
const KEYWORD_HINTS = [ 'pass', 'pwd', 'secret', 'token', 'key', 'psk', 'auth', 'bearer', 'basic' ];

function read_log() {
	let p = null;
	const lines = [];
	let bytes = 0;
	try {
		p = popen('/sbin/logread -l ' + MAX_LINES, 'r');
		if (!p) return { ok: false, text: '' };
		let line;
		while ((line = p.read('line')) != null) {
			push(lines, line);
			bytes += length(line);
			while (length(lines) > 1 && bytes > MAX_BYTES) {
				bytes -= length(shift(lines));
			}
		}
		const rc = p.close();
		if (type(rc) != 'int' || rc != 0) return { ok: false, text: '' };
	} catch (e) {
		try { if (p) p.close(); } catch (e2) {}
		return { ok: false, text: '' };
	}
	return { ok: true, text: join('', lines) };
}

function syslog_tag(line) {
	let m = match(line, /^[A-Za-z]{3}[ \t]+[A-Za-z]{3}[ \t]+[0-9]+[ \t]+([0-9:]+[ \t]+)?([0-9]+[ \t]+)?([^ \t]+[ \t]+)?[a-z]+\.[a-z]+[ \t]+([A-Za-z0-9_.-]+)(\[[0-9]+\])?:/);
	return m ? m[4] : null;
}

function redact(line) {
	let s = '' + (line ?? '');
	const lower = lc(s);
	let hinted = false;
	for (let hint in KEYWORD_HINTS)
		if (index(lower, hint) >= 0) { hinted = true; break; }
	/* keep only scheme and host from URLs: paths and queries can carry tokens */
	if (index(s, '://') >= 0)
		s = replace(s, /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^\/ \t?#]*@)?([^\/ \t?#]+)[^ \t]*/g, '$1$3/…');
	if (hinted) {
		s = replace(s, /(^|[^A-Za-z0-9_])(authorization)[ \t"']*[=:].*/gi, '$1$2=[redacted]');
		s = replace(s, /(^|[^A-Za-z0-9_])(password|passwd|pwd|secret|token|apikey|api_key|key|psk|sae_password|auth_secret|wpa_psk_file|access_token|client_secret|wpa_passphrase|passphrase)[ \t"']*[=:][ \t]*("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|[^ \t,;]+)/gi, '$1$2=[redacted]');
		s = replace(s, /(^|[^A-Za-z0-9_])(password|passwd|pwd|secret|token|psk|access_token|client_secret|wpa_passphrase|passphrase)[ \t]+("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|[^ \t,;]+)/gi, '$1$2 [redacted]');
		s = replace(s, /(Bearer|Basic)[ \t]+("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|[^ \t"',;]+)/gi, '$1 [redacted]');
	}
	if (length(s) >= 32) {
		s = replace(s, /[A-Za-z0-9+_\/-]{32,}={0,2}/g, function(tok) {
			if (index(tok, '/') < 0)
				return '[redacted]';
			if (substr(tok, 0, 1) == '/' || substr(tok, length(tok) - 1, 1) == '/' || index(tok, '//') >= 0)
				return tok;
			/* relative paths are usually all-lowercase; mixed-case Base64 is a secret */
			if (tok == lc(tok))
				return tok;
			return '[redacted]';
		});
	}
	return substr(s, 0, MAX_LINE);
}

return { 'easywrt.logs': {
	read: { call: read_log },
	events: { call: function() {
		const r = read_log();
		if (!r.ok) return r;
		const parts = split(r.text, '\n');
		if (length(parts) && parts[length(parts) - 1] == '') pop(parts);
		const visible = [];
		for (let line in parts)
			if (syslog_tag(line) != 'easywrt-admins') push(visible, line);
		const lines = map(slice(visible, -MAX_EVENT_LINES), redact);
		let start = length(lines);
		let bytes = 0;
		for (let i = length(lines) - 1; i >= 0; i--) {
			const n = length(lines[i]) + (start < length(lines) ? 1 : 0);
			if (bytes + n > MAX_BYTES) break;
			bytes += n;
			start = i;
		}
		return { ok: true, text: join('\n', slice(lines, start)) };
	} }
} };
