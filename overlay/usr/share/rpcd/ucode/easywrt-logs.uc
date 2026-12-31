// Fixed, argument-free system log reads for read-only sessions.
// `read` is the raw log for administrators; `events` redacts common secrets
// before returning lines to monitoring users.
'use strict';
import { popen } from 'fs';

const MAX_BYTES = 262144;
const MAX_LINES = 5000;
const MAX_LINE = 2048;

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
		p.close();
	} catch (e) {
		try { if (p) p.close(); } catch (e2) {}
		return { ok: false, text: '' };
	}
	return { ok: true, text: join('', lines) };
}

function redact(line) {
	let s = '' + (line ?? '');
	/* keep only scheme and host from URLs: paths and queries can carry tokens */
	s = replace(s, /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^\/ \t?#]*@)?([^\/ \t?#]+)[^ \t]*/g, '$1$3/…');
	s = replace(s, /(Bearer|Basic)[ \t]+[A-Za-z0-9._~+=-]+/gi, '$1 [redacted]');
	s = replace(s, /(^|[^A-Za-z0-9_])(password|passwd|pwd|secret|token|apikey|api_key|authorization|key|psk|sae_password|auth_secret|wpa_psk_file|access_token|client_secret|wpa_passphrase|passphrase)[ \t"']*[=:][ \t]*("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|[^ \t,;]+)/gi, '$1$2=[redacted]');
	s = replace(s, /(^|[^A-Za-z0-9_])(password|passwd|pwd|secret|token|psk|access_token|client_secret|wpa_passphrase|passphrase)[ \t]+("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|[^ \t,;]+)/gi, '$1$2 [redacted]');
	s = replace(s, /[A-Za-z0-9+_-]{32,}={0,2}/g, '[redacted]');
	return substr(s, 0, MAX_LINE);
}

return { 'easywrt.logs': {
	read: { call: read_log },
	events: { call: function() {
		const r = read_log();
		if (!r.ok) return r;
		const lines = slice(map(split(r.text, '\n'), redact), -MAX_LINES);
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
