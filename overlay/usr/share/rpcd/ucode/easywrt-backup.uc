// SPDX-License-Identifier: GPL-2.0-only
// rpcd ucode plugin: object "easywrt.backup", on-router configuration snapshots.
'use strict';

import { list, create, download, remove } from 'cortex.backup';

return { 'easywrt.backup': {
	list: {
		call: () => list()
	},
	create: {
		args: { note: '' },
		call: (req) => create(req.args ?? {})
	},
	download: {
		args: { id: '' },
		call: (req) => download(req.args ?? {})
	},
	delete: {
		args: { id: '' },
		call: (req) => remove(req.args ?? {})
	}
} };
