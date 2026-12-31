// rpcd ucode plugin: object "easywrt.timeline", recent local events and device state.
'use strict';

import { snapshot } from 'cortex.timeline';

let bus;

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
	let sid = req?.args?.ubus_rpc_session;
	let denied = () => snapshot({ include_admins: false });
	if (type(sid) != 'string' || !length(sid))
		return denied();
	try { bus ??= require('ubus').connect(); } catch (e) { bus = null; }
	if (!bus)
		return denied();
	let call = bus.defer('session', 'access', {
		ubus_rpc_session: sid, scope: 'ubus', object: 'easywrt.admins', function: 'list'
	}, (rc, res) => {
		let allowed = rc == 0 && type(res) == 'object' && res.access === true;
		req.reply(snapshot({ include_admins: allowed }));
	});
	return call ?? denied();
}

const methods = {
	events: {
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
