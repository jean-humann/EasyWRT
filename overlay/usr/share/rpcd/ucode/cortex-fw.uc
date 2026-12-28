// cortex.fw: read-only fw4 nftables policy hit counters.
// Licensed under GPL-2.0-only.
'use strict';

import { popen, error } from 'fs';

const MAX_BYTES = 2 * 1024 * 1024;
const CHUNK_SIZE = 16384;
const FW4_PREFIX = '!fw4: ';
const NFT_ARGV = [ 'nft', '-j', 'list', 'table', 'inet', 'fw4' ];

function read_nft_json() {
	let p = null;
	try {
		p = popen(NFT_ARGV, 'r');
		// Fallback for older OpenWrt ucode builds where fs.popen only accepts a string.
		if (!p && error() == 'Invalid argument')
			p = popen('nft -j list table inet fw4 2>/dev/null', 'r');
		if (!p) return null;

		const chunks = [];
		let total = 0;
		while (true) {
			const buf = p.read(CHUNK_SIZE);
			if (buf == null || length(buf) == 0)
				break;
			total += length(buf);
			if (total > MAX_BYTES) {
				p.close();
				return null;
			}
			push(chunks, buf);
		}

		const rc = p.close();
		if (type(rc) != 'int' || rc != 0)
			return null;

		return join('', chunks);
	} catch (e) {
		try { if (p) p.close(); } catch (e2) {}
		return null;
	}
}

function parse_counters(raw) {
	if (type(raw) != 'string' || !length(raw))
		return null;

	let doc = null;
	try {
		doc = json(raw);
	} catch (e) {
		return null;
	}

	if (type(doc) != 'object' || type(doc.nftables) != 'array')
		return null;

	const counters = {};
	const prefix_len = length(FW4_PREFIX);

	for (let entry in doc.nftables) {
		if (type(entry) != 'object' || type(entry.rule) != 'object')
			continue;

		const rule = entry.rule;
		if (rule.family != null && rule.family != 'inet')
			continue;
		if (rule.table != null && rule.table != 'fw4')
			continue;

		const comment = rule.comment;
		if (type(comment) != 'string' || substr(comment, 0, prefix_len) != FW4_PREFIX)
			continue;

		const name = substr(comment, prefix_len);
		if (!length(name) || type(rule.expr) != 'array')
			continue;

		let counter = null;
		for (let expr in rule.expr) {
			if (type(expr) == 'object' && type(expr.counter) == 'object') {
				counter = expr.counter;
				break;
			}
		}
		if (!counter)
			continue;

		const packets = counter.packets;
		const bytes = counter.bytes;
		if ((type(packets) != 'int' && type(packets) != 'double') || !(packets >= 0))
			continue;
		if ((type(bytes) != 'int' && type(bytes) != 'double') || !(bytes >= 0))
			continue;

		let agg = counters[name];
		if (!agg) {
			agg = { packets: 0, bytes: 0, rules: 0 };
			counters[name] = agg;
		}
		agg.packets += packets;
		agg.bytes += bytes;
		agg.rules += 1;
	}

	return counters;
}

const methods = {
	counters: {
		call: function() {
			const raw = read_nft_json();
			const counters = parse_counters(raw);
			if (counters == null)
				return { available: false, counters: {} };
			return { available: true, counters };
		}
	}
};

return { 'cortex.fw': methods };
