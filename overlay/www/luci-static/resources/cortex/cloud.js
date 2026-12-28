'use strict';
'require baseclass';
'require rpc';
'require cortex.data as data';

const status = rpc.declare({ object: 'easywrt.cloud', method: 'status' });
const connect = rpc.declare({ object: 'easywrt.cloud', method: 'connect', params: ['provider', 'origin', 'url', 'token', 'interval', 'scope'], nobatch: true });
const scope = rpc.declare({ object: 'easywrt.cloud', method: 'scope', params: ['scope'], nobatch: true });
const callInterval = rpc.declare({ object: 'easywrt.cloud', method: 'interval', params: ['interval'], nobatch: true });
const disconnect = rpc.declare({ object: 'easywrt.cloud', method: 'disconnect', nobatch: true });
const history = rpc.declare({ object: 'easywrt.cloud', method: 'history', params: ['days'], nobatch: true });

const intervals = [1, 5, 15, 30, 60];
const providerName = value => value === 'turso' ? 'Turso' : 'Cloudflare';
const minutes = n => n === 1 ? _('1 minute') : _('%s minutes').format(n);
const validInterval = value => intervals.includes(Number(value));
const tursoUrl = value => {
	const m = /^(?:libsql|https):\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)*\.turso\.io)$/.exec(value);
	return !!m && m[1].length <= 253;
};
const tursoToken = value => value.length <= 2048 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);

function cloudHistory(h) {
	const { E, button, note, warn, ranking, primary } = h;
	const output = E('div', { role: 'status', class: 'ew-stack' });
	const periods = [1, 7, 30, 90, 365].map(days => button(days === 1 ? _('1 day') : days === 365 ? _('1 year') : _('%s days').format(days), async ev => {
		const selected = ev.currentTarget;
		periods.forEach(b => {
			b.disabled = true;
			b.classList.toggle(primary, b === selected);
			b.setAttribute('aria-pressed', String(b === selected));
		});
		output.textContent = _('Loading uploaded history…');
		try {
			const result = await history(days);
			if (!Array.isArray(result?.domains) || !Number.isSafeInteger(result.windows) || !Number.isSafeInteger(result.total)) throw new Error();
			output.replaceChildren(result.windows ? E('strong', {}, [_('%s queries').format(result.total), ' · ', _('%s reporting periods').format(result.windows)]) : note(_('No uploaded history for this period.')));
			if (result.dropped) output.append(warn(_('Incomplete history. Dropped: %s').format(result.dropped)));
			if (result.domains.length) output.append(ranking(result.domains.slice(0, 50).map(row => [String(row.name), row.queries])));
			else if (result.windows) output.append(note(_('No domain counts are available for this range.')));
		} catch { output.replaceChildren(warn(_('Could not load cloud history. Choose a range to try again.'), true)); }
		finally { periods.forEach(b => b.disabled = false); }
	}));
	return h.el('div', 'ew-stack', [E('h4', {}, [_('Uploaded history')]), h.el('div', 'ew-row', periods), output]);
}

function cloud(state, info, commit, retry, h) {
	const { E, el, button, note, warn, choice, approve, time, primary } = h;
	const root = el('div', 'ew-stack', []);
	const connected = state.mode === 'cloud';
	const currentProvider = info.provider === 'turso' ? 'turso' : 'cloudflare';
	const currentName = providerName(currentProvider);
	const currentInterval = validInterval(info.interval) ? Number(info.interval) : 30;
	const previous = connected && info.scope !== 'totals' ? 'domains' : 'totals';
	let scopeValue = previous;
	const labels = { totals: _('DNS totals only'), domains: _('Domain names and query counts') };
	const privacy = E('div', { class: 'ew-scope', role: 'radiogroup', 'aria-label': _('What to upload') }, [E('h4', {}, [_('What to upload')])]);
	for (const value of Object.keys(labels)) {
		const totals = value === 'totals';
		privacy.append(choice('cloud-scope', value, labels[value], totals ? _('No domain names') : _('Includes private domain names'), value === previous, async () => {
			if (!connected) { scopeValue = value; return; }
			const effect = totals ? _('The next upload will exclude domain names from the current period and queued data.') : _('This includes private domain names already collected in the current reporting period.');
			if (!await approve(totals ? _('Upload totals only?') : _('Upload domain names?'), [note(effect), note(_('Older periods stay in uploaded history.'))], totals ? _('Use totals only') : _('Include domain names'))) {
				const old = privacy.querySelector('[value="' + previous + '"]');
				old.checked = true;
				old.focus();
				return;
			}
			commit(() => scope(value), _('Changing upload settings…'), _('Could not confirm the change. Check what will be uploaded.'));
		}));
	}
	const intervalOptions = intervals.map(n => E('option', { value: n }, [minutes(n)]));
	if (connected || info.configured) {
		const disconnectLabel = connected ? _('Disconnect %s').format(currentName) : _('Remove token');
		const stop = button(disconnectLabel, async () => {
			const message = connected ? _('Stop uploads, remove the cloud token and use temporary memory.') : _('This will not change your current storage location.');
			if (await approve(connected ? _('Disconnect %s?').format(currentName) : _('Remove the token?'), [note(message), note(_('Uploaded history stays in the cloud.'))], disconnectLabel))
				commit(() => disconnect(), _('Removing the cloud token…'), _('Could not confirm disconnection. Check cloud settings.'));
		}, 'ew-link');
		root.append(el('div', 'ew-between', [E('h3', {}, [currentName]), stop]));
		if (info.origin) root.append(note(info.origin));
		if (info.url) root.append(note(info.url));
		if (!connected) {
			root.append(warn(_('This router still has a cloud token. Remove it before connecting again.')));
			return root;
		}
		if (!info.configured) root.append(warn(_('The cloud configuration is missing or invalid. Disconnect and set it up again.'), true));
		else if (!info.curl) root.append(warn(_('Install curl on the router to resume uploads and view history.')));
		if (!info.active) root.append(note(_('Uploads are paused.')));
		if (info.lastError) root.append(warn(_('The last upload failed. Check the %s address and token. Unsent counts can be lost during an outage.').format(currentName), true));
		root.append(note(info.lastUpload ? _('Last upload: %s').format(time(info.lastUpload)) : _('No confirmed uploads yet.')));
		root.append(note(_('Uploads every %s. Unsent counts are lost on restart.').format(minutes(currentInterval))));
		if (info.configured) {
			const select = E('select', { change: async () => {
				const next = Number(select.value);
				if (!validInterval(next)) return;
				commit(() => callInterval(next), _('Saving the upload interval…'), _('Could not confirm the upload interval. Check the current setting.'));
			} }, intervalOptions);
			select.value = String(currentInterval);
			root.append(el('label', 'ew-field', [_('Upload every'), select]));
			root.append(privacy);
		}
		if (info.configured && info.curl) root.append(cloudHistory(h));
		return root;
	}

	const heading = E('h3', {}, [_('Connect Cloudflare')]);
	root.append(heading);
	if (!info.curl) {
		root.append(note(_('Install curl on the router to use cloud storage.')), button(_('Check again'), retry));
		return root;
	}
	const { protocol, hostname } = window.location;
	const local = protocol === 'http:' && /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(hostname) && /^\d+\.\d+\.\d+\.\d+$/.test(hostname);
	const secure = window.isSecureContext && (protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(hostname));
	if (!secure && !local) {
		const url = new URL(L.url('admin/settings/storage'), window.location.origin);
		url.protocol = 'https:';
		url.port = '';
		root.append(warn(_('Open settings over HTTPS before entering your cloud token.')), privacy, E('a', { href: url.href }, [_('Open settings over HTTPS')]));
		return root;
	}

	let providerValue = currentProvider;
	const providerGroup = E('div', { class: 'ew-scope', role: 'radiogroup', 'aria-label': _('Provider') }, [E('h4', {}, [_('Provider')])]);
	for (const [value, title, hint] of [
		['cloudflare', _('Cloudflare'), _('Worker with D1 and R2')],
		['turso', _('Turso'), _('Hosted SQLite database')]
	]) {
		providerGroup.append(choice('cloud-provider', value, title, hint, value === providerValue, () => {
			providerValue = value;
			renderFields();
		}));
	}
	root.append(providerGroup);
	const fields = el('div', 'ew-stack', []);
	root.append(fields);
	const intervalSelect = E('select', {}, intervalOptions);
	intervalSelect.value = String(currentInterval);
	root.append(el('label', 'ew-field', [_('Upload every'), intervalSelect]));
	root.append(privacy);

	let origin, url, token, addressInput, invalidAddress, invalidToken;
	function renderFields() {
		const turso = providerValue === 'turso';
		const name = providerName(providerValue);
		heading.textContent = _('Connect %s').format(name);
		fields.replaceChildren();
		fields.append(E('a', {
			href: turso ? data.repoUrl('/blob/main/docs/storage.md#turso') : data.repoUrl('/blob/main/cloudflare/README.md#operator-setup'),
			target: '_blank', rel: 'noopener noreferrer'
		}, [turso ? _('How to set up Turso') : _('How to set up Cloudflare')]));
		invalidAddress = E('span', { class: 'ew-error', role: 'alert' });
		invalidToken = E('span', { class: 'ew-error', role: 'alert' });
		token = E('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
		if (turso) {
			url = addressInput = E('input', { type: 'url', placeholder: 'https://database-name.turso.io', spellcheck: 'false' });
			fields.append(
				el('label', 'ew-field', [_('Database URL'), url, invalidAddress, note(_('Use the libSQL or HTTPS address from Turso.'))]),
				el('label', 'ew-field', [_('Database token'), token, invalidToken, note(_('Create a token for this database in Turso.'))])
			);
		} else {
			origin = addressInput = E('input', { type: 'url', placeholder: 'https://worker.account.workers.dev', spellcheck: 'false' });
			fields.append(
				el('label', 'ew-field', [_('Worker address'), origin, invalidAddress]),
				el('label', 'ew-field', [_('Worker token'), token, invalidToken, note(_('Use your EasyWRT Worker token, not your Cloudflare account token.'))])
			);
		}
	}
	renderFields();
	root.append(button(_('Connect and enable uploads'), async () => {
		const turso = providerValue === 'turso';
		const name = providerName(providerValue);
		const address = turso ? url.value.trim() : addressInput.value.trim().replace(/\/$/, '');
		const valid = turso ? tursoUrl(address) : address.length <= 261 && /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2}workers\.dev$/.test(address);
		const validToken = turso ? tursoToken(token.value) : /^[a-f0-9]{64}$/.test(token.value);
		invalidAddress.textContent = valid ? '' : turso ? _('Enter a Turso database address without a path.') : _('Enter an HTTPS workers.dev address without a path.');
		invalidToken.textContent = validToken ? '' : turso ? _('Enter the Turso database token.') : _('Enter 64 characters using digits and lowercase a–f.');
		addressInput.setAttribute('aria-invalid', String(!valid));
		token.setAttribute('aria-invalid', String(!validToken));
		if (!valid || !validToken) return (valid ? token : addressInput).focus();
		const interval = Number(intervalSelect.value);
		if (!validInterval(interval)) return intervalSelect.focus();
		const consent = [E('strong', {}, [labels[scopeValue]]), note(address),
			note(state.collecting === false ? _('Uploads start when DNS Activity is on and repeat every %s.').format(minutes(interval)) : _('Send counts now and every %s while DNS Activity is on.').format(minutes(interval))),
			note(scopeValue === 'totals' ? _('No domain names are sent.') : _('Includes private domain names.')),
			note(_('Client addresses are not included. %s can see the router’s public IP.').format(name))];
		consent.push(note(_('Unsent counts are lost on restart. No new copies will be saved to internal storage or USB.')));
		const warning = h.consequence(state, 'cloud');
		if (warning) consent.push(warn(warning));
		const secret = token.value;
		token.value = '';
		if (!await approve(_('Enable %s uploads?').format(name), consent, _('Enable uploads'))) return token.focus();
		commit(() => connect(providerValue, turso ? '' : address, turso ? address : '', secret, interval, scopeValue), _('Connecting to %s…').format(name), _('Could not connect. Check the %s address, token and current storage location.').format(name), { preview: 'cloud' });
	}, primary));
	return root;
}

function render(state, info, commit, retry, h) {
	return cloud(state, info, commit, retry, h);
}

return baseclass.extend({ status, connect, scope, interval: callInterval, disconnect, history, render });
