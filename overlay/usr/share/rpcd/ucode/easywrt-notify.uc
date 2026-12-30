// SPDX-License-Identifier: GPL-2.0-only
// rpcd ucode plugin: object "easywrt.notify", optional webhook notifications.
'use strict';

import { status, save, test } from 'cortex.notify';

return { 'easywrt.notify': {
	status: { call: () => status() },
	save: {
		args: { enabled: false, url: '', secret: '', clear_secret: false,
			wan_restored: false, ap_offline: false, new_device: false, update_failed: false },
		call: (req) => save(req.args ?? {})
	},
	test: { call: () => test() }
} };
