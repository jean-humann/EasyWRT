'use strict';
import { access } from 'fs';
import { storage } from 'cortex.storage';
import { usage_extra } from 'cortex.cloud';
const service = '/etc/init.d/easywrt-cloud';
function select(action, args) {
	let result = storage(action, args);
	if (result.ok && action == 'connect') {
		let enabled = system([service, 'enabled']) == 0;
		let ready = enabled || system([service, 'enable']) == 0;
		if (!ready || system([service, 'start']) != 0) {
			if (ready && !enabled) system([service, 'disable']);
			let rollback = storage('cloudDisconnect');
			return rollback.ok ? { error: 'service' } : rollback;
		}
	} else if (result.ok && action == 'cloudDisconnect' && access(service, 'x')) {
		let stopped = system([service, 'stop']) == 0;
		if (system([service, 'disable']) != 0 || !stopped) return { error: 'service_stop' };
	}
	return result;
}
/* each read is a request to the cloud; the router uploads at the configured interval */
let usage_cache;
function usage() {
	if (!usage_cache || time() - usage_cache.at >= 300 || time() < usage_cache.at)
		usage_cache = { at: time(), value: usage_extra() };
	return usage_cache.value;
}
return { 'easywrt.cloud': {
	status: { call: () => storage('cloudStatus') },
	connect: { args: { provider: 'cloudflare', origin: '', url: '', token: '', interval: 30, scope: '' }, call: req => select('connect', req.args) },
	disconnect: { call: () => select('cloudDisconnect') },
	scope: { args: { scope: '' }, call: req => storage('cloudScope', req.args.scope) },
	interval: { args: { interval: 0 }, call: req => storage('cloudInterval', req.args) },
	history: { args: { days: 0 }, call: req => storage('history', { days: req.args.days }) },
	usage: { call: usage }
} };
