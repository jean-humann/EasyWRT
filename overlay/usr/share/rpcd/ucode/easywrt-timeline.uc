// rpcd ucode plugin: object "easywrt.timeline", recent local events and device state.
'use strict';

import { snapshot, range } from 'cortex.timeline';

function optional(name) {
	try {
		let load = loadstring("import * as mod from '" + name + "'; return mod;");
		if (type(load) != 'function') return null;
		let mod = load();
		return type(mod) == 'object' ? mod : null;
	} catch (e) { return null; }
}

function state(req) {
	let mod = optional('cortex.devicestate');
	let empty = { time: time(), first: null, last: null, clients: [], aps: [] };
	if (!mod || type(mod.state) != 'function') return empty;
	try { return mod.state(req?.args ?? {}); }
	catch (e) { return empty; }
}

function changes(req) {
	let mod = optional('cortex.devicestate');
	let empty = { first: null, last: null, items: [] };
	if (!mod || type(mod.changes) != 'function') return empty;
	try { return mod.changes(req?.args ?? {}); }
	catch (e) { return empty; }
}

function events(req) {
	const args = req?.args ?? {};
	if (!args.from && !args.to) return snapshot();
	return range(args.from, args.to);
}

const methods = {
	events: {
		args: { from: 0, to: 0 },
		call: events
	},
	state: {
		args: { time: 0 },
		call: state
	},
	changes: {
		args: { from: 0, to: 0, mac: '', ticks: 0, known: '', version: '' },
		call: changes
	}
};

return { 'easywrt.timeline': methods };
