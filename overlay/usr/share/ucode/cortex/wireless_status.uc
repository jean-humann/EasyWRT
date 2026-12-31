// Explicit allowlist of non-secret Wi-Fi status fields for monitoring sessions.
// Never copy a whole config object: keys, passwords and secrets stay behind.
'use strict';

const RADIO_CFG = [ 'disabled', 'band', 'channel', 'hwmode', 'htmode', 'country', 'txpower', 'cell_density' ];
const RADIO_IW = [ 'channel', 'frequency', 'txpower', 'hwmodes', 'hwmodes_text', 'htmodes', 'country' ];
const IFACE_CFG = [ 'mode', 'ssid', 'network', 'disabled', 'hidden', 'isolate', 'wds', 'ifname', 'encryption', 'ieee80211w' ];
const IFACE_IW = [ 'channel', 'frequency', 'txpower', 'hwmodes', 'hwmodes_text', 'htmodes', 'country', 'ssid', 'mode', 'bitrate', 'signal', 'noise' ];

function scalar(v) {
	return type(v) == 'string' || type(v) == 'int' || type(v) == 'bool' || type(v) == 'double';
}
function scalars(v) {
	if (type(v) != 'array') return false;
	for (let x in v) if (!scalar(x)) return false;
	return true;
}
function pick(src, keys) {
	let out = {};
	if (type(src) != 'object') return out;
	for (let i = 0; i < length(keys); i++) {
		let k = keys[i];
		let v = src[k];
		if (scalar(v)) out[k] = v;
		else if (type(v) == 'array' && scalars(v)) out[k] = v;
	}
	return out;
}

function filter(raw) {
	let out = {};
	if (type(raw) != 'object') return out;
	for (let name, r in raw) {
		if (type(r) != 'object') continue;
		let radio = {
			up: !!r.up,
			disabled: !!r.disabled,
			config: pick(r.config, RADIO_CFG),
			iwinfo: pick(r.iwinfo, RADIO_IW),
			interfaces: []
		};
		for (let wi in (r.interfaces ?? [])) {
			if (type(wi) != 'object') continue;
			let iface = {
				section: wi.section,
				ifname: wi.ifname,
				config: pick(wi.config, IFACE_CFG)
			};
			if (type(wi.iwinfo) == 'object') iface.iwinfo = pick(wi.iwinfo, IFACE_IW);
			push(radio.interfaces, iface);
		}
		out[name] = radio;
	}
	return out;
}
export { filter };
