// Allowlisted Wi-Fi status for monitoring sessions. Takes no arguments.
'use strict';
import { connect } from 'ubus';
import { filter } from 'cortex.wireless_status';

const bus = connect();
return { 'easywrt.wireless': {
	status: { call: function() {
		if (!bus) return {};
		let raw = bus.call('network.wireless', 'status', {});
		return filter(raw ?? {});
	} }
} };
