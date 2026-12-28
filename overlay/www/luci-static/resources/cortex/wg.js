'use strict';
'require baseclass';
'require dom';
'require rpc';
'require uci';
'require cortex.set as set';
'require cortex.data as data';
// Modified by EasyWRT on 2026-12-28; based on luci-cortex by dtechterminal.

/*
 * WireGuard helpers for Settings > VPN: keys through luci-proto-wireguard's
 * rpc (luci.wireguard), the UCI model of servers and their clients, free
 * subnets and addresses, and the client configuration (text, download,
 * copy, QR code drawn with luci-lib-uqr, MIT). A client's private key is
 * never stored: it only exists in the configuration shown on creation.
 * Licensed to the public under the Apache License 2.0.
 */

const callKeys = rpc.declare({ object: 'luci.wireguard', method: 'generateKeyPair', expect: { keys: {} } });
const callPub = rpc.declare({ object: 'luci.wireguard', method: 'getPublicAndPrivateKeyFromPrivate', params: [ 'privkey' ], expect: { keys: {} } });
const callPsk = rpc.declare({ object: 'luci.wireguard', method: 'generatePsk', expect: { psk: '' } });
const callInst = rpc.declare({ object: 'luci.wireguard', method: 'getWgInstances', expect: { '': {} } });
const callDependencies = rpc.declare({ object: 'easywrt', method: 'dependencies', expect: { modules: {} } });

const KEY = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;

/* a server's clients are sections of type wireguard_<iface> */
const PROTO = 'wireguard';
const peerType = (iface) => `${PROTO}_${iface}`;

/* the first port offered to a new server */
const PORT = 51820;

/* new servers get 192.168.<n>.1/24, from n = SUBNET_FIRST up */
const SUBNET_FIRST = 7;
const subnetAt = (n) => `192.168.${n}.1/24`;

/* the firewall rule that opens a server's port from the WAN, found by name */
const RULE = (n) => `Allow-WireGuard-${n}`;

/* "a.b.c.d/n" (or a bare address, /32) -> [ first, size ] of the network, or null */
function range(cidr) {
	const m = /^([0-9.]+)(?:\/([0-9]+))?$/.exec(cidr || '');
	const n = m && data.ip2n(m[1]);

	if (n == null || (m[2] != null && +m[2] > 32))
		return null;

	const b = m[2] == null ? 32 : +m[2];

	return [ data.netOf(n, b), 2 ** (32 - b) ];
}

const overlap = (a, b) => a && b && a[0] < b[0] + b[1] && b[0] < a[0] + a[1];

return baseclass.extend({
	KEY, PORT, SUBNET_FIRST, range, subnetAt, RULE,

	/* required packages this router lacks */
	missing: () => set.quiet(callDependencies(), {}).then((m) => L.toArray(m?.vpn?.missing)),

	/* a failed call gets the same plain sentence as a bad answer */
	keys() {
		const no = () => new Error(_('The router could not generate a WireGuard key pair.'));

		return callKeys().then((k) => {
			if (!KEY.test(k?.priv || '') || !KEY.test(k?.pub || ''))
				throw no();

			return k;
		}, () => { throw no(); });
	},

	psk() {
		const no = () => new Error(_('The router could not generate a preshared key.'));

		return callPsk().then((k) => {
			if (!KEY.test(k || ''))
				throw no();

			return k;
		}, () => { throw no(); });
	},

	pub: (priv) => set.quiet(callPub(priv), {}).then((k) => KEY.test(k?.pub || '') ? k.pub : ''),
	instances: () => set.quiet(callInst(), {}),

	/* WireGuard interfaces that listen on a port (tunnels only dial out) */
	servers: () => uci.sections('network', 'interface').filter((s) => s.proto == PROTO && s.listen_port),
	peers: (iface) => uci.sections('network', peerType(iface)),
	v4: (s) => L.toArray(s?.addresses).filter((a) => a.indexOf(':') < 0)[0] || '',

	/* "192.168.7.0/24" for "192.168.7.1/24" */
	net(cidr) {
		const r = range(cidr);

		return r ? `${data.n2ip(r[0])}/${32 - Math.log2(r[1])}` : null;
	},

	/* error text when cidr overlaps a local network or another VPN */
	clash(cidr, skip) {
		const r = range(cidr);
		const lan = set.lans().filter((s) => s.proto == 'static' && overlap(r, range(set.subnet(s))))[0];
		const vpn = uci.sections('network', 'interface').filter((s) => s.proto == PROTO && s['.name'] != skip &&
			L.toArray(s.addresses).some((a) => overlap(r, range(a))))[0];

		if (lan) return _('This subnet overlaps the network %s.').format(data.netLabel(lan['.name']));
		if (vpn) return _('This subnet overlaps the VPN %s.').format(vpn['.name']);

		return null;
	},

	freeSubnet() {
		for (let i = SUBNET_FIRST; i < 255; i++)
			if (!this.clash(subnetAt(i)))
				return subnetAt(i);

		return '';
	},

	freeName: () => set.nextIfName('wg'),

	/* is the port taken by a server other than skip? */
	portUsed(port, skip) {
		return this.servers().some((s) => s['.name'] != skip && String(s.listen_port) == String(port));
	},

	/* the first port from PORT up that no server uses */
	freePort() {
		let p = PORT;

		while (p < 65535 && this.portUsed(p)) p++;

		return String(p);
	},

	/* a server's listen port: one port, not taken by another server */
	vPort(v, skip) {
		return set.vPort(v, true) || (String(v).indexOf('-') >= 0 ? _('Enter one port.') : null) ||
			(this.portUsed(v, skip) ? _('Another VPN server uses this port.') : null);
	},

	/* the server's WAN rule */
	rule: (n) => uci.sections('firewall', 'rule').filter((r) => r.name == RULE(n))[0],

	/* the zones a server can join: never the WAN's */
	zones: () => uci.sections('firewall', 'zone').filter((z) => z.name && !set.isWanZone(z)).map((z) => z.name),

	/* make zone (a name, or null for none) the only one iface is in */
	setZone(iface, zone) {
		uci.sections('firewall', 'zone').forEach((z) => {
			const nets = L.toArray(z.network), has = nets.indexOf(iface) >= 0;

			if (has && z.name != zone)
				set.put('firewall', z['.name'], 'network', nets.filter((n) => n != iface));
			else if (!has && z.name == zone)
				set.put('firewall', z['.name'], 'network', nets.concat(iface));
		});
	},

	/*
	 * Stage a server: v { name, enabled, port, addr, zone, dns, endpoint }. A
	 * new one (s unset) also gets a key pair from the router and the rule that
	 * opens its UDP port from the WAN; nothing is staged when that fails.
	 * v.addr is left out once clients have addresses in the subnet.
	 */
	async saveServer(s, v) {
		const sid = s ? s['.name'] : v.name;

		if (!s) {
			const k = await this.keys();

			uci.add('network', 'interface', sid);
			uci.set('network', sid, 'proto', PROTO);
			uci.set('network', sid, 'private_key', k.priv);

			if (!this.rule(sid)) {
				const r = uci.add('firewall', 'rule');

				[ [ 'name', RULE(sid) ], [ 'src', set.WAN_ZONE ], [ 'proto', 'udp' ], [ 'target', 'ACCEPT' ] ]
					.forEach(([ key, val ]) => uci.set('firewall', r, key, val));
			}
		}

		const rule = this.rule(sid);

		set.put('network', sid, 'listen_port', v.port);
		if (v.addr && v.addr != this.v4(s))
			set.put('network', sid, 'addresses', [ v.addr ].concat(L.toArray(s?.addresses).filter((a) => a.indexOf(':') >= 0)));
		set.put('network', sid, 'cortex_dns', v.dns);
		set.put('network', sid, 'cortex_endpoint', v.endpoint);
		set.put('network', sid, 'disabled', v.enabled ? null : '1');
		if (rule) {
			set.put('firewall', rule['.name'], 'dest_port', v.port);
			set.put('firewall', rule['.name'], 'enabled', v.enabled ? null : '0');
		}
		this.setZone(sid, v.zone);
	},

	/* stage the removal of a server, its clients, WAN rule and zone membership */
	removeServer(name) {
		this.peers(name).forEach((p) => uci.remove('network', p['.name']));
		uci.remove('network', name);
		if (this.rule(name)) uci.remove('firewall', this.rule(name)['.name']);
		this.setZone(name, null);
	},

	/*
	 * Stage a new client of the server section srv: v { name, enabled, usePsk }.
	 * Nothing is staged when a key cannot be made. Returns { sid, priv, address,
	 * psk } for its configuration; the private key is not stored.
	 */
	async createPeer(srv, v) {
		const ip = this.nextIp(srv);

		if (!ip)
			throw new Error(_('The server\'s subnet has no free address.'));

		const k = await this.keys();
		const psk = v.usePsk ? await this.psk() : '';
		const sid = uci.add('network', peerType(srv['.name']));

		uci.set('network', sid, 'description', v.name);
		uci.set('network', sid, 'public_key', k.pub);
		uci.set('network', sid, 'allowed_ips', [ `${ip}/32` ]);
		if (psk) uci.set('network', sid, 'preshared_key', psk);
		if (!v.enabled) uci.set('network', sid, 'disabled', '1');

		return { sid, priv: k.priv, address: `${ip}/32`, psk };
	},

	/* a client's latest handshake (Unix time) as text */
	handshake: (t) => +(t || 0) ? _('%t ago').format(Math.max(0, Date.now() / 1000 - +t)) : _('Never'),

	/* the first address of the server's subnet nobody has, or null */
	nextIp(srv) {
		const r = range(this.v4(srv));
		const used = [ this.v4(srv) ].concat(...this.peers(srv['.name']).map((p) => L.toArray(p.allowed_ips)))
			.map((a) => data.ip2n(a.split('/')[0]));

		for (let n = r ? r[0] + 1 : 0; r && n < r[0] + r[1] - 1; n++)
			if (used.indexOf(n) < 0)
				return data.n2ip(n);

		return null;
	},

	/* the client's wg-quick configuration */
	conf(o) {
		return [
			'[Interface]',
			`PrivateKey = ${o.priv}`,
			`Address = ${o.address}`,
			`DNS = ${o.dns}`,
			'',
			'[Peer]',
			`PublicKey = ${o.pub}`,
			o.psk ? `PresharedKey = ${o.psk}` : null,
			'AllowedIPs = 0.0.0.0/0, ::/0',
			`Endpoint = ${o.host.indexOf(':') >= 0 ? `[${o.host}]` : o.host}:${o.port}`,
			'PersistentKeepalive = 25',
			''
		].filter((l) => l != null).join('\n');
	},

	/* the configuration with its QR code, Download and Copy */
	confNode(text, file) {
		const ta = E('textarea', { 'class': 'u-mono', 'readonly': '', 'rows': 11, 'spellcheck': 'false',
			'aria-label': _('Client configuration'), 'style': 'width:100%;font-size:11px' }, [ text ]);
		const qr = E('div', { 'style': 'max-width:240px;margin:12px auto;background:#fff;padding:8px;border-radius:4px' });
		const msg = E('span', { 'class': 'u-muted', 'role': 'status' });

		L.require('uqr').then((uqr) => {
			const svg = E(uqr.renderSVG(text, { pixelSize: 4, whiteColor: 'white', blackColor: 'black' }));

			svg.setAttribute('style', 'width:100%;height:auto;display:block');
			svg.setAttribute('role', 'img');
			svg.setAttribute('aria-label', _('QR code of the configuration'));
			dom.content(qr, svg);
		}).catch(() => qr.remove());

		return E('div', {}, [
			qr,
			ta,
			E('div', { 'class': 'u-slinks' }, [
				E('button', { 'type': 'button', 'class': 'u-link', 'click': () => {
					const url = URL.createObjectURL(new Blob([ text ], { type: 'text/plain' }));
					const a = E('a', { 'href': url, 'download': file });

					document.body.appendChild(a);
					a.click();
					a.remove();
					setTimeout(() => URL.revokeObjectURL(url), 1000);
				} }, [ _('Download') ]),
				E('button', { 'type': 'button', 'class': 'u-link', 'click': () => {
					const done = () => dom.content(msg, _('Copied'));

					if (navigator.clipboard && window.isSecureContext)
						return navigator.clipboard.writeText(text).then(done);

					ta.select();
					if (document.execCommand('copy')) done();
				} }, [ _('Copy') ]),
				msg
			])
		]);
	}
});
