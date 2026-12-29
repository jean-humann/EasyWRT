'use strict';
'require view';
'require dom';
'require uci';
'require ui';
'require cortex.set as set';
'require cortex.data as data';
'require cortex.ui as cui';
'require cortex.wg as wg';
// Modified by EasyWRT on 2026-12-28; based on luci-cortex by dtechterminal.

/*
 * Settings > VPN: WireGuard servers on this router and their clients. A
 * server is a network interface with proto wireguard in a firewall zone plus
 * a rule opening its UDP port from the WAN; each client is a
 * wireguard_<iface> peer. Edits are staged as UCI. Licensed to the public
 * under the Apache License 2.0.
 */

return view.extend({
	load() {
		return Promise.all([
			set.useStyles(), uci.load([ 'network', 'firewall' ]), wg.missing(), wg.instances(), set.ifaces(),
			typeof set.canWrite == 'function' ? set.canWrite([ 'admin', 'settings', 'vpn' ]) : true
		]);
	},

	render([ , , missing, live, ifaces, writable ]) {
		this.writable = writable !== false;
		const names = set.wans().map((s) => s['.name']);
		const wan = ifaces.filter((i) => i.up && names.indexOf(i.interface) >= 0 && i['ipv4-address']?.length)[0];
		const ip = wan?.['ipv4-address'][0].address || '';

		this.missing = missing;
		this.live = live || {};
		this.ifaces = ifaces || [];
		/* a private WAN address cannot be an endpoint */
		this.privateIp = data.isPrivate4(ip) ? ip : '';
		this.wanIp = this.privateIp ? '' : ip;
		this.root = E('div', { 'class': 'u-set' });
		this.draw();

		return this.root;
	},

	draw() {
		const servers = wg.servers();
		const clients = [].concat(...servers.map((s) => wg.peers(s['.name']).map((p) => ({ p, srv: s['.name'] }))));
		const ready = !this.missing.length;

		dom.content(this.root, [
			this.writable ? '' : (typeof set.readOnlyNote == 'function' ? set.readOnlyNote() : ''),
			ready ? '' : set.info(E('span', {}, [
				_('VPN needs %s. Install the missing packages, then restart the router.').format(this.missing.join(', ')), ' ',
				E('a', { 'class': 'u-link', 'href': L.url('admin/settings/management') }, [ _('Open Management') ])
			])),
			this.privateIp ? set.info(this.reachText()) : '',
			set.box(_('VPN Server'), 'lock', [
				set.table([
					[ _('Name'), (s) => set.status(s.disabled != '1' && !!this.live[s['.name']], s['.name']) ],
					[ _('Subnet'), (s) => wg.net(wg.v4(s)) || '-' ],
					[ _('UDP Port'), (s) => s.listen_port ],
					[ _('Firewall Zone'), (s) => this.zoneLabel(set.zoneOf(s['.name'])?.name) ],
					[ _('Clients'), (s) => String(wg.peers(s['.name']).length) ]
				], servers, this.writable ? (s) => this.editServer(s) : null, _('No VPN servers yet.'))
			], [ this.writable && ready ? [ _('Create New'), () => this.editServer(null) ] : null ]),
			servers.length ? set.box(_('Clients'), 'users', [
				set.table([
					[ _('Name'), (r) => set.status(r.p.disabled != '1', r.p.description || _('Unnamed')) ],
					[ _('VPN Server'), (r) => r.srv ],
					[ _('Address'), (r) => L.toArray(r.p.allowed_ips).join(', ') || '-' ],
					[ _('Last Handshake'), (r) => this.handshake(r.srv, r.p.public_key) ]
				], clients, this.writable ? (r) => this.editPeer(r.p) : null, _('No clients yet.'))
			], [ this.writable && ready ? [ _('Create New'), () => this.createPeer(servers) ] : null ]) : ''
		]);
	},

	zoneLabel: (z) => z ? data.netLabel(z) : _('None'),

	reachText() {
		return (data.isCGNAT(this.privateIp) ?
			_('Devices on the Internet cannot reach this router directly: its WAN address %s is shared by your ISP (CGNAT). Ask the ISP for a public address, or use a host name that points to the router\'s public IPv6 address.') :
			_('Devices on the Internet cannot reach this router directly: its WAN address %s is private. Forward the server\'s UDP port on the router in front of this one, and enter that router\'s public address in the server settings.')).format(this.privateIp);
	},

	handshake(iface, key) {
		const p = (this.live[iface]?.peers || []).filter((x) => x.public_key == key)[0];

		return wg.handshake(p?.latest_handshake);
	},

	editServer(s) {
		if (!this.writable) return;
		const name = s?.['.name'];
		const f = new set.Form();
		const zone = s ? set.zoneOf(name)?.name || '' : 'lan';
		const zones = wg.zones();
		const used = !!s && wg.peers(name).length > 0;
		const title = s ? name : _('Create VPN Server');

		if (s && zones.indexOf(zone) < 0)
			zones.unshift(zone);

		if (!s)
			f.input('name', _('Name'), wg.freeName(), { validate: set.vNewNet });
		f.check('enabled', '', s ? s.disabled != '1' : true, _('Enabled'));
		f.input('port', _('UDP Port'), s?.listen_port || wg.freePort(), {
			help: !s || wg.rule(name) ? _('A firewall rule opens this port to the Internet.') :
				_('No rule named %s opens this port to the Internet. Add one in Policy Engine.').format(wg.RULE(name)),
			validate: (v) => wg.vPort(v, name) });
		f.select('zone', _('Firewall Zone'), zone, zones.map((z) => [ z, this.zoneLabel(z) ]), {
			help: _('Clients get the same access as devices in this zone. In LAN they can reach your local devices, this router and the Internet.'),
			validate: (v) => v || s ? null : _('Choose a firewall zone.') });
		if (used)
			f.text(_('Gateway IP/Subnet'), wg.v4(s) || '-');
		else
			f.input('addr', _('Gateway IP/Subnet'), s ? wg.v4(s) : wg.freeSubnet(this.ifaces), { placeholder: wg.subnetAt(wg.SUBNET_FIRST),
				help: _('The router\'s address inside the VPN. Clients get addresses from this subnet.'),
				validate: (v) => wg.vAddr(v, name, this.ifaces) });
		f.input('endpoint', _('Public Address'), s?.cortex_endpoint || '', { placeholder: this.wanIp || 'vpn.example.com',
			help: this.wanIp ? _('The address or host name clients connect to. Leave empty to use the current WAN address. If that address changes, use a Dynamic DNS name.') :
				_('The address or host name clients connect to.'),
			validate: (v) => !v ? (this.wanIp ? null : _('Enter the public address or host name.')) :
				/^[A-Za-z0-9.-]+$/.test(v) || data.isIp(v) ? null : _('Enter an address or host name without a port.') });
		f.input('dns', _('DNS Server'), s?.cortex_dns || '', { placeholder: _('This router'),
			validate: (v) => data.splitList(v).every(data.isIp) ? null : _('Enter IP addresses.') });

		cui.drawer(title, (close) => {
			const done = () => { close(); this.draw(); };

			return set.editor({
				title, form: f, creating: !s,
				note: used ? _('Existing clients keep the port, public address and DNS server they were created with. Create them again if you change these.') : null,
				applyLabel: s ? null : _('Create'),
				back: done, saved: done,
				save: (v) => wg.saveServer(s, v),
				remove: s ? () => wg.removeServer(name) : null,
				removeLabel: _('Remove VPN Server'),
				removeText: _('Remove this VPN server and all of its clients?')
			});
		});
	},

	/* the address clients of server s connect to */
	host(s) { return s?.cortex_endpoint || this.wanIp; },

	/*
	 * The configuration is shown while the editor is still saving, before the
	 * changes are applied: LuCI reloads the page after that, and the private
	 * key in it is not stored anywhere.
	 */
	createPeer(servers) {
		if (!this.writable) return;
		const f = new set.Form();
		const srvOf = (n) => servers.filter((s) => s['.name'] == n)[0];
		let sid = null;

		f.input('name', _('Name'), '', { validate: (v) => v ? null : _('Enter a name.') });
		f.select('server', _('VPN Server'), servers[0]['.name'], servers.map((s) => [ s['.name'], s['.name'] ]), {
			validate: (n) => this.host(srvOf(n)) ? null : _('Enter a public address for this server first.') });
		f.check('enabled', '', true, _('Enabled'));
		f.check('usePsk', '', true, _('Use a preshared key'), {
			help: _('Adds protection against traffic being recorded now and decrypted later. Turn it off only for a device that does not support it.') });

		cui.drawer(_('Create Client'), (close) => {
			const done = () => { close(); this.draw(); };

			return set.editor({
				title: _('Create Client'), form: f, creating: true, applyLabel: _('Create'), back: done, saved: done,
				save: async (v) => {
					const s = srvOf(v.server);
					const pub = await wg.pub(s.private_key || '');

					if (!pub)
						throw new Error(_('The router could not read the server\'s public key.'));
					/* a retry after a failed save replaces the first attempt */
					if (sid)
						uci.remove('network', sid);

					const c = await wg.createPeer(s, v);

					sid = c.sid;
					await this.showConf(v.name, wg.conf({ priv: c.priv, address: c.address, psk: c.psk, pub,
						dns: data.splitList(s.cortex_dns || wg.v4(s).split('/')[0]).join(', '), host: this.host(s), port: s.listen_port }));
				}
			});
		});
	},

	/* resolves when the user has the configuration */
	showConf(name, text) {
		const file = `${name.replace(/[^\w.-]+/g, '_').slice(0, 32)}.conf`;

		return new Promise((resolve) => ui.showModal(_('Configuration of %s').format(name), [
			E('p', {}, [ _('Scan the QR code in the WireGuard app, or import the file. Save it now: it holds the client\'s private key and cannot be shown again.') ]),
			wg.confNode(text, file),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button-positive important', 'click': () => { ui.hideModal(); resolve(); } }, [ _('Continue') ])
			])
		]));
	},

	editPeer(p) {
		if (!this.writable) return;
		const f = new set.Form();
		const title = p.description || _('Client');

		f.input('name', _('Name'), p.description || '', { validate: (v) => v ? null : _('Enter a name.') });
		f.check('enabled', '', p.disabled != '1', _('Enabled'));
		f.text(_('Address'), L.toArray(p.allowed_ips).join(', ') || '-');

		cui.drawer(title, (close) => {
			const done = () => { close(); this.draw(); };

			return set.editor({
				title, form: f,
				note: _('If the device lost its configuration, remove this client and create it again.'),
				back: done, saved: done,
				save: async (v) => {
					set.put('network', p['.name'], 'description', v.name);
					set.put('network', p['.name'], 'disabled', v.enabled ? null : '1');
				},
				remove: () => uci.remove('network', p['.name']),
				removeLabel: _('Remove Client'),
				removeText: _('Remove this client? Its device can no longer connect.')
			});
		});
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
