'use strict';
'require view';
'require dom';
'require rpc';
'require cortex.set as set';

/*
 * Settings › Notifications: one webhook, the events sent to it, a test
 * and the last delivery. The access token is write-only.
 * Licensed to the public under the Apache License 2.0.
 */

const callStatus = rpc.declare({ object: 'easywrt.notify', method: 'status', reject: true });
const callSave = rpc.declare({ object: 'easywrt.notify', method: 'save', reject: true,
	params: [ 'enabled', 'url', 'secret', 'clear_secret', 'wan_restored', 'ap_offline', 'new_device', 'update_failed' ] });
const callTest = rpc.declare({ object: 'easywrt.notify', method: 'test', reject: true });

const EVENTS = [
	[ 'wan_restored', _('Internet restored') ],
	[ 'ap_offline', _('Access point offline') ],
	[ 'new_device', _('New device') ],
	[ 'update_failed', _('EasyWRT update failed') ]
];
const ERRORS = {
	url_required: _('Enter a webhook URL.'),
	url: _('Enter a full https:// address.'),
	insecure: _('Use https://. Plain http:// works only for addresses on your network.'),
	secret: _('The token has characters that cannot be used.'),
	storage: _('The router could not store this.'),
	service: _('Saved, but the notification service did not respond.'),
	curl_missing: _('Install the curl package to send notifications.'),
	dns: _('The host name was not found.'),
	connect: _('The connection was refused.'),
	timeout: _('The server did not answer in time.'),
	tls: _('The secure connection failed. Check the certificate.'),
	transport: _('The request could not be sent.'),
	redirect: _('The server redirected the request. Enter the final address.')
};

function reason(r) {
	const text = ERRORS[r?.error] || (r?.status ? _('The server rejected the request.') : _('The router did not answer.'));
	return r?.status ? _('%s (HTTP %d)').format(text, r.status) : text;
}

return view.extend({
	load() {
		return Promise.all([
			set.useStyles(),
			callStatus().catch(() => null),
			typeof set.canWrite == 'function' ? set.canWrite([ 'admin', 'settings', 'notify' ]) : true
		]);
	},

	render([ , state, writable ]) {
		this.writable = writable !== false;
		const root = E('div', { 'class': 'u-set u-ov' });

		if (!state) {
			root.appendChild(set.box(_('Notifications'), null, [ E('p', {}, [ _('Notifications are not available.') ]) ]));
			return root;
		}

		this.body = E('div');
		root.appendChild(set.box(_('Notifications'), null, [ this.body ]));
		this.draw(state);

		return root;
	},

	draw(state) {
		const f = new set.Form(() => { say(''); });
		const msg = E('span', { 'class': 'u-ebar-msg', 'role': 'status' });
		const last = E('span');
		const say = (text, tone) => {
			msg.className = `u-ebar-msg${tone ? ` ${tone}` : ''}`;
			dom.content(msg, text);
		};
		const showLast = (s) => {
			const l = s.last, name = EVENTS.find((e) => e[0] == l?.event)?.[1] || _('Test');

			dom.content(last, [
				l ? E('div', {}, [ [ new Date(l.time * 1000).toLocaleString(), name,
					l.ok ? _('Delivered (HTTP %d)').format(l.status) : reason(l) ].join(' · ') ]) : _('Nothing sent yet.'),
				s.queued ? E('div', {}, [ _('Waiting to be sent: %d').format(s.queued) ]) : ''
			]);
		};

		f.check('enabled', _('Webhook'), state.enabled, _('Send notifications'), { toggle: true });
		f.input('url', _('Webhook URL'), state.url, { type: 'url', placeholder: 'https://',
			validate: (v, all) => !v ? (all.enabled ? ERRORS.url_required : null) : /^https?:\/\/[^\s\/]/.test(v) ? null : ERRORS.url });
		f.input('secret', _('Access token'), '', { password: true,
			placeholder: state.has_secret ? _('Saved. Leave blank to keep it for the same protocol, host and port.') : _('Optional'),
			help: _('Sent as a Bearer token.'), show: (v) => !v.clear_secret,
			validate: (v) => /^[!#-\[\]-~]{0,512}$/.test(v) ? null : ERRORS.secret });
		if (state.has_secret)
			f.check('clear_secret', '', false, _('Remove the saved token'));
		f.multi('events', _('Notify about'), EVENTS.filter((e) => state.events?.[e[0]]).map((e) => e[0]), EVENTS);
		f.text(_('Last delivery'), last);
		f.refresh();
		showLast(state);

		const run = (busy, job) => {
			save.disabled = test.disabled = true;
			say(busy);
			return job().catch(() => say(reason(null), 'u-bad')).finally(() => { save.disabled = test.disabled = false; });
		};
		const save = E('button', { 'type': 'button', 'class': 'btn cbi-button-positive important', 'click': () => {
			if (!this.writable) return;
			if (!f.validate()) return;

			const v = f.values(), clear = !!v.clear_secret;

			return run(_('Saving…'), () => callSave(v.enabled, v.url, clear ? '' : v.secret, clear,
				...EVENTS.map((e) => v.events.includes(e[0]))).then((r) => {
				if (!r?.ok) return say(reason(r), 'u-bad');
				this.draw(r)(_('Saved.'), 'u-ok');
				this.body.querySelector('.cbi-button-positive').focus();
			}));
		} }, [ _('Save') ]);
		const test = E('button', { 'type': 'button', 'class': 'btn', 'click': () => {
			if (!this.writable) return;
			if (f.dirty()) return say(_('Save your changes before sending a test.'), 'u-bad');
			if (!state.url) return say(ERRORS.url_required, 'u-bad');

			return run(_('Sending…'), () => callTest().then((r) => {
				say(r?.ok ? _('Test delivered (HTTP %d).').format(r.status) : reason(r), r?.ok ? 'u-ok' : 'u-bad');
				return callStatus().then(showLast, () => {});
			}));
		} }, [ _('Send test') ]);

		if (!this.writable) {
			f.node.querySelectorAll('input, select, textarea, button').forEach((el) => { el.disabled = true; });
		}

		dom.content(this.body, [
			this.writable ? '' : (typeof set.readOnlyNote == 'function' ? set.readOnlyNote() : ''),
			state.curl ? '' : set.info(ERRORS.curl_missing),
			f.node,
			this.writable ? E('div', { 'class': 'u-ebar' }, [ msg, test, save ]) : ''
		]);

		return say;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
