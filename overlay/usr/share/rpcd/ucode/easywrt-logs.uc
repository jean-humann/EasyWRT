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
	let text = '';
	try {
		p = popen('/sbin/logread', 'r');
		if (!p) return { ok: false, text: '' };
		text = p.read(MAX_BYTES) ?? '';
		p.close();
	} catch (e) {
		try { if (p) p.close(); } catch (e2) {}
		return { ok: false, text: '' };
	}
	return { ok: true, text: substr(text, 0, MAX_BYTES) };
}

function redact(line) {
	let s = '' + (line ?? '');
	/* keep only scheme and host from URLs: paths and queries can carry tokens */
	s = replace(s, /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^\/ \t?#]*@)?([^\/ \t?#]+)[^ \t]*/g, '$1$3/…');
	s = replace(s, /(Bearer|Basic)[ \t]+[A-Za-z0-9._~+=-]+/gi, '$1 [redacted]');
	s = replace(s, /(password|passwd|pwd|secret|token|apikey|api_key|authorization|key|psk|sae_password|auth_secret|wpa_psk_file)[ \t]*[=:][ \t]*("[^"]*"|'[^']*'|[^ \t]+)/gi, '$1=[redacted]');
	s = replace(s, /[A-Za-z0-9+_-]{32,}={0,2}/g, '[redacted]');
	return substr(s, 0, MAX_LINE);
}

return { 'easywrt.logs': {
	read: { call: read_log },
	events: { call: function() {
		const r = read_log();
		if (!r.ok) return r;
		const lines = split(r.text, '\n');
		return { ok: true, text: join('\n', map(slice(lines, -MAX_LINES), redact)) };
	} }
} };
