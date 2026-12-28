'use strict';
'require view';
'require dom';
'require uci';
'require ui';
'require cortex.set as set';
'require cortex.data as data';
'require cortex.ui as cui';
'require cortex.fw as fw';
// Modified by EasyWRT on 2026-12-28; based on luci-cortex by dtechterminal.

/*
 * Settings > Policy Engine > Policy Table (UniFi Network 11.1): every
 * policy in one table: firewall rules (and, with View Default Policies,
 * the zone verdicts and masquerading), port forwards, NAT rules, DNS
 * records, policy-based routes and static routes, with 11.1's filter
 * column (Policy Type, Action, Protocols, Source, Destination, Interface).
 * Firewall rules, port forwards, DNS records and policy-based routes open
 * their editors in the drawer; edits are staged as UCI. Replaces Firewall & Security
 * (admin/settings/security). Licensed to the public under the Apache
 * License 2.0.
 */

/* the fw4 rule helpers are cortex/fw.js's (enabled, protocol), the list
   splitter data.js's */
const on = fw.on;
const list = data.splitList;
/* a port forward matches TCP, UDP or both */
const FWD_PROTO = fw.PROTO.filter(([ k ]) => k == fw.PROTO_DEFAULT || k == 'tcp' || k == 'udp');
const TYPES = [ [ 'all', _('All Policies') ], [ 'dns', _('DNS Records') ], [ 'rule', _('Firewall') ], [ 'nat', _('NAT Rules') ],
	[ 'pbr', _('Policy routing') ], [ 'redirect', _('Port Forwarding') ], [ 'route', _('Static Routes') ] ];
/* what a routing rule (network rule / rule6) does with the traffic it matches */
const PBR_ACTIONS = [ [ 'unicast', _('Use a routing table') ], [ 'blackhole', _('Blackhole') ], [ 'unreachable', _('Unreachable') ], [ 'prohibit', _('Prohibit') ] ];
/* the options editPbr() edits; matches it only keeps count as conditions too */
const PBR_MATCH = [ 'src', 'dest', 'in', 'out', 'mark' ];
const PBR_KEPT_MATCH = [ 'tos', 'ipproto', 'sport', 'dport', 'uidrange' ];
const PBR_EDITED = PBR_MATCH.concat('name', 'disabled', 'action', 'goto', 'lookup', 'priority');
const FACETS = [ [ 'action', _('Action') ], [ 'proto', _('Protocols') ], [ 'src', _('Source') ], [ 'dst', _('Destination') ], [ 'iface', _('Interface') ] ];

return view.extend({
	load() {
		return Promise.all([ fw.load(), set.quiet(uci.load('dhcp'), null) ]).then(([ m ]) => m);
	},

	render(m) {
		this.m = m;
		this.type = location.hash === '#rules' ? 'pbr' : 'all';
		this.defs = true;
		this.sel = {};
		this.pg = {};
		this.root = E('div', { 'class': 'u-set u-pt' });
		this.list();

		return this.root;
	},

	/* Every policy as a row: { type, sub, name, enabled, builtin, action, proto, srcZone, src[], dstZone, dst[], dport[], iface, open() } */
	rows() {
		const m = this.m;
		const back = () => this.list();
		const nets = (z) => m.nets(m.zone(z)).map(data.netLabel).join(', ');
		const go = (path) => () => location.href = L.url(path);
		const out = m.policies().map((p) => ({
			type: p.kind == 'redirect' ? 'redirect' : 'rule', sub: p.kind == 'redirect' ? _('Port Forwarding') : _('Firewall'), builtin: p.kind == 'builtin',
			name: p.name, enabled: p.enabled !== false, action: fw.ACTION[p.action] || p.action, proto: p.protoText,
			srcZone: m.label(p.src), src: p.srcAddr, dstZone: m.label(p.dest), dst: p.destAddr, dport: p.destPort,
			iface: p.kind == 'redirect' ? nets(p.src) : p.s?.device || '',
			counterKey: p.counterKey || null, counterOn: !!p.counterOn,
			open: p.kind == 'rule' ? () => fw.editRule(this.root, m, p.s, null, back) : p.kind == 'redirect' ? () => this.editFwd(p.s)
				: () => location.href = L.url('admin/settings/policy/zones') + fw.pairHash(p.src, p.dest)
		}));

		m.zones().filter((z) => z.masq == '1').forEach((z) => out.push({ type: 'nat', sub: _('Masquerade NAT'), builtin: true, enabled: true,
			name: _('Masquerade to %s').format(m.label(z.name)), action: fw.ACTION.SNAT, proto: _('All'), srcZone: '', src: list(z.masq_src),
			dstZone: m.label(z.name), dst: list(z.masq_dest), dport: [], iface: nets(z.name), open: go('admin/settings/policy/zones') }));

		const natSections = uci.sections('firewall', 'nat').map((s, i) => [ s, 'nat', i ]);
		const snatRedirects = uci.sections('firewall', 'redirect').map((s, i) => [ s, 'redirect', i ]).filter(([ s ]) => (s.target || '').toUpperCase() == 'SNAT');

		natSections.concat(snatRedirects).forEach(([ s, kind, idx ]) => {
			const t = (s.target || (s['.type'] == 'nat' ? 'SNAT' : 'DNAT')).toUpperCase();

			out.push({ type: 'nat', sub: t == 'MASQUERADE' ? _('Masquerade NAT') : _('Source NAT'), name: s.name || s['.name'], enabled: on(s),
				action: fw.ACTION[t == 'MASQUERADE' ? 'SNAT' : t] || t, proto: s.proto ? m.protoText(s) : _('All'), srcZone: s.src ? m.label(s.src) : '',
				src: list(s.src_ip), dstZone: s.dest ? m.label(s.dest) : '', dst: list(s.dest_ip), dport: list(s.dest_port),
				iface: s.device || (s.src ? nets(s.src) : ''),
				counterKey: fw.fw4Name(s, kind, idx), counterOn: s.counter != '0',
				open: go(s['.type'] == 'nat' ? 'admin/network/firewall/snats' : 'admin/network/firewall/forwards') });
		});

		uci.sections('dhcp', 'domain').concat(uci.sections('dhcp', 'cname')).forEach((s) => {
			const cname = s['.type'] == 'cname';
			const to = cname ? s.target : s.ip;

			out.push({ type: 'dns', sub: cname ? _('DNS Alias (CNAME)') : String(to || '').indexOf(':') >= 0 ? _('DNS Host (AAAA)') : _('DNS Host (A)'),
				name: (cname ? s.cname : s.name) || s['.name'], enabled: true, action: _('Resolve'), proto: '', srcZone: '', src: [], dstZone: '',
				dst: list(to), dport: [], iface: '', open: cname ? go('admin/network/dhcp') : () => this.editDns(s) });
		});

		for (const family of ['rule', 'rule6']) {
			/* netifd numbers a rule without a priority by its place among the enabled ones */
			let pos = 1;
			const rules = uci.sections('network', family).map((s) => {
				const order = s.priority != null && s.priority !== '' && !isNaN(+s.priority) ? +s.priority : pos;

				if (s.disabled != '1') pos++;
				return { s, order };
			}).sort((a, b) => a.order - b.order);
			for (const { s } of rules) {
				const action = s.action && s.action != 'unicast' ? PBR_ACTIONS.find(([ k ]) => k == s.action)?.[1] || s.action : (s.goto != null ? _('Go to rule %s').format(s.goto) :
					s.lookup == null ? _('Unspecified') : data.isMainTable(s.lookup) ? _('Main table') : _('Table %s').format(s.lookup));
				out.push({ type: 'pbr', sub: family === 'rule6' ? _('IPv6 rule') : _('IPv4 rule'),
					name: s.name || (s.priority != null ? _('Priority %s').format(s.priority) : _('Routing rule')),
					priority: s.priority, label: s.name, version: family === 'rule6' ? 'IPv6' : 'IPv4', enabled: s.disabled != '1', action,
					proto: s.ipproto || _('All'), srcZone: '', src: list(s.src), dstZone: '', dst: list(s.dest),
					dport: list(s.dport || s.dest_port), iface: [s.in && _('From %s').format(data.netLabel(s.in)),
						s.out && _('To %s').format(data.netLabel(s.out))].filter(Boolean).join(' · '),
					open: () => this.editPbr(s) });
			}
		}

		uci.sections('network', 'route').concat(uci.sections('network', 'route6')).forEach((s) => {
			const dst = s.target ? (s.netmask && s.target.indexOf('/') < 0 ? `${s.target}/${set.mask2bits(s.netmask)}` : s.target) : _('Any');

			out.push({ type: 'route', sub: _('Static Route'), name: dst, enabled: s.disabled != '1', action: s.gateway ? _('Route via %s').format(s.gateway) : _('Route'),
				proto: _('All'), srcZone: '', src: [], dstZone: '', dst: [ dst ], dport: [], iface: data.netLabel(s.interface || ''),
				open: () => location.href = `${L.url('admin/settings/policy/routing')}#route=${encodeURIComponent(s['.name'])}` });
		});

		return out;
	},

	/* the values a row offers to a filter; Source/Destination: zone, then addresses or Any */
	vals(r, k) {
		const ends = (z, a) => (z && z != _('Any') ? [ `z:${z}` ] : []).concat(a.length ? a.map((x) => `a:${x}`) : [ '*' ]);

		return k == 'src' ? ends(r.srcZone, r.src) : k == 'dst' ? ends(r.dstZone, r.dst) : k == 'iface' ? list(r.iface) : r[k] ? [ r[k] ] : [];
	},

	list() {
		const policies = this.rows();
		const all = this.defs ? policies : policies.filter(r => !r.builtin);
		const n = (t) => all.filter((r) => t == 'all' || r.type == t).length;

		const routing = this.type === 'pbr';

		const typed = all.filter((r) => this.type == 'all' || r.type == this.type);
		const pass = (r, skip) => FACETS.every(([ k ]) => k == skip || !this.sel[k]?.size || this.vals(r, k).some((v) => this.sel[k].has(v)));
		const rows = typed.filter((r) => pass(r));
		const redraw = () => { this.pg.page = 0; this.list(); };
		const defs = policies.filter((r) => r.builtin).length;
		const radio = ([ k, t ]) => E('label', { class: 'u-check' }, [
			E('input', { type: 'radio', name: 'u-ptype', checked: this.type === k ? '' : null,
				'change': () => { this.type = k; this.sel = {}; redraw(); } }),
			E('span', {}, [ k == 'all' ? t : `${t} (${n(k)})` ]) ]);
		/* one facet: its values with counts (over the rows the other filters leave) */
		const facet = ([ k, title ]) => {
			const cnt = new Map();
			const sel = this.sel[k] || new Set();

			typed.filter((r) => pass(r, k)).forEach((r) => new Set(this.vals(r, k)).forEach((v) => cnt.set(v, (cnt.get(v) || 0) + 1)));
			sel.forEach((v) => cnt.has(v) || cnt.set(v, 0));

			if (!cnt.size || (!sel.size && cnt.size === 1 && [...cnt.values()][0] === rows.length))
				return '';

			const kinds = k == 'src' || k == 'dst' ? [ [ '*', _('Any') ], [ 'z:', _('Zones') ], [ 'a:', _('IP Addresses') ] ] : [ [ '', '' ] ];
			const body = [];

			kinds.forEach(([ pre, cap ]) => {
				const vs = [ ...cnt.keys() ].filter((v) => pre == '*' ? v == '*' : v != '*' && v.startsWith(pre)).sort((a, b) => cnt.get(b) - cnt.get(a) || a.localeCompare(b));

				if (!vs.length) return;
				if (cap) body.push(E('div', { 'class': 'u-pt-cap' }, [ cap ]));

				vs.forEach((v) => body.push(cui.check(v == '*' ? _('Any') : v.replace(/^[za]:/, ''), cnt.get(v), sel.has(v), (c) => {
					c ? sel.add(v) : sel.delete(v);
					this.sel[k] = sel;
					redraw();
				})));
			});

			return cui.group(`pt-${k}`, title, body);
		};
		const [ shown, foot ] = fw.pager(rows, this.pg, () => this.list(), 25);
		const many = (a) => a.length ? a.join(', ') : _('Any');
		const counts = this.m.counterNameCounts();

		dom.content(this.root, [
			E('div', { 'class': 'u-pt-side' }, [
				E('button', { 'type': 'button', 'class': 'btn u-pt-new', 'click': () => routing ? this.editPbr(null) : this.create() }, [ routing ? _('Create Routing Rule') : _('Create New Policy') ]),
				routing || !defs ? '' : E('label', { 'class': 'u-check u-pt-defs' }, [ E('input', { 'type': 'checkbox', 'checked': this.defs ? '' : null,
					'change': (ev) => { this.defs = ev.target.checked; redraw(); } }), E('span', {}, [ _('View Default Policies (%d)').format(defs) ]) ]),
				cui.group('pt-type', _('Policy Type'), E('div', { 'role': 'radiogroup', 'aria-label': _('Policy Type') }, TYPES.filter(([k]) => k === 'all' || k === 'pbr' || k === this.type || n(k)).map(radio))),
				...FACETS.map(facet),
				E('button', { 'type': 'button', 'class': 'u-link u-pt-clear', 'disabled': this.type !== 'all' || Object.values(this.sel).some((s) => s.size) ? null : '',
					'click': () => { this.type = 'all'; this.sel = {}; redraw(); } }, [ _('Clear Filters') ])
			]),
			E('div', { 'class': 'u-pt-main' }, [
				routing ? set.table([
					[ _('Priority'), r => r.priority ?? _('Auto') ],
					[ _('Name'), r => [r.label, !r.enabled && _('Disabled')].filter(Boolean).join(' · ') || '-' ],
					[ _('IP Version'), r => r.version ],
					[ _('Interface'), r => r.iface || _('Any') ],
					[ _('Source'), r => many(r.src) ],
					[ _('Destination'), r => many(r.dst) ],
					[ _('Action'), r => r.action ],
					[ _('Protocol'), r => r.proto ],
					[ _('Destination port'), r => many(r.dport) ]
				], shown, r => r.open(), n('pbr') ? _('No matching routing rules.') : _('No routing rules configured.')) : set.table([
					[ _('Name'), (r) => E('span', { 'class': `u-sc-name${r.enabled ? '' : ' u-muted'}` }, [ r.name ]) ],
					[ _('Policy Type'), (r) => r.sub ],
					[ _('Action'), (r) => r.action ],
					[ _('Protocol'), (r) => r.proto || '-' ],
					[ _('Src. Zone'), (r) => r.srcZone || '-' ],
					[ _('Source'), (r) => r.type == 'dns' ? '-' : many(r.src) ],
					[ _('Dst. Zone'), (r) => r.dstZone || '-' ],
					[ _('Destination'), (r) => many(r.dst) ],
					[ _('Dst. Port'), (r) => r.type == 'dns' ? '-' : many(r.dport) ],
					[ _('Interface'), (r) => r.iface || '-' ],
					[ fw.hitsHead(), (r) => fw.hitsCell(this.m, r, counts), 'u-fw-hits-col' ]
				], shown, (r) => r.open(), _('No matching policies.')),
				foot,
				routing ? set.links([ [ _('Routing table'), L.url('admin/settings/policy/routing') ], [ _('Internet connections'), L.url('admin/settings/internet') ], [ _('Routing rules in LuCI'), L.url('admin/network/routes') ] ]) :
				set.links([ [ _('Zones'), L.url('admin/settings/policy/zones') ], [ _('Firewall rules in LuCI'), L.url('admin/network/firewall/rules') ] ])
			])
		]);
	},

	/* 11.1's Create New Policy: pick the kind first */
	create() {
		const back = () => this.list();
		const pick = (icon, label, fn) => E('button', { 'type': 'button', 'class': 'btn', 'click': () => { ui.hideModal(); fn(); } }, [ cui.icon(icon), label ]);

		ui.showModal(_('Create New Policy'), [
			E('div', { 'class': 'u-pt-kinds' }, [
				pick('shield', _('Firewall Policy'), () => fw.editRule(this.root, this.m, null, null, back)),
				pick('external-link', _('Port Forward'), () => this.editFwd(null)),
				pick('globe', _('DNS Record'), () => this.editDns(null)),
				pick('route', _('Routing Rule'), () => this.editPbr(null)),
				pick('route', _('Static Route'), () => location.href = `${L.url('admin/settings/policy/routing')}#new`),
				pick('arrow-down-up', _('NAT Rule (LuCI)'), () => location.href = L.url('admin/network/firewall/snats'))
			]),
			E('div', { 'class': 'right' }, [ E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]) ])
		]);
	},

	host(s, title, f, save, remove) {
		cui.drawer(title, (close) => set.editor({
			title, creating: !s, applyLabel: !s ? _('Add') : null, form: f,
			back: () => { close(); this.list(); },
			saved: () => { close(); this.list(); },
			save, remove, removeLabel: _('Remove Policy')
		}));
	},

	/* a DNS host record (dnsmasq "domain": name -> address) */
	editDns(s) {
		const f = new set.Form();

		f.input('name', _('Domain Name'), s?.name || '', { placeholder: 'nas.lan', validate: (v) => /^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(v) ? null : _('Enter a host name.') });
		f.input('ip', _('IP Address'), s?.ip || '', { placeholder: '192.168.1.20', validate: (v) => data.isIp(v) ? null : _('Enter an IPv4 or IPv6 address.') });

		this.host(s, s ? s.name : _('Create DNS Record'), f, (v) => {
			const sid = s ? s['.name'] : uci.add('dhcp', 'domain');

			set.put('dhcp', sid, 'name', v.name);
			set.put('dhcp', sid, 'ip', v.ip);
		}, s ? () => uci.remove('dhcp', s['.name']) : null);
	},

	/*
	 * The port-forward editor in the drawer, in the 10.6 policy order:
	 * Name, Source Zone (any or IP) with its port, Action, Destination
	 * (forward IP and port), then IP version and protocol. Values fw4's DNAT
	 * cannot match are shown disabled.
	 */
	editFwd(s) {
		const f = new set.Form();
		const zones = this.m.zones().map((z) => [ z.name, data.netLabel(z.name) ]);
		const NA = true;

		f.input('name', _('Name'), s?.name || '', { validate: (v) => v ? null : _('Enter a name.') });
		f.check('enabled', _('Enabled'), s ? on(s) : true);
		f.head(_('Source Zone'));
		f.select('src', '', s?.src || 'wan', zones, { help: _('Where the connections come from; normally the Internet (WAN).') });
		f.radios('src_kind', '', L.toArray(s?.src_ip).length ? 'ip' : 'any', [ [ 'any', _('Any') ], [ 'device', _('Device'), NA ], [ 'ip', _('IP') ] ]);
		f.input('src_ip', '', L.toArray(s?.src_ip).join(' '), { show: (v) => v.src_kind == 'ip', placeholder: '203.0.113.0/24',
			validate: (v, all) => all.src_kind != 'ip' || (v && v.split(/\s+/).every((x) => /^[\d.]+(\/\d+)?$/.test(x))) ? null : _('IPv4 addresses or subnets.') });
		f.radios('src_pk', _('Port'), 'specific', [ [ 'any', _('Any'), NA ], [ 'specific', _('Specific') ], [ 'list', _('List'), NA ] ],
			{ help: _('A port forward always matches one external port or range.') });
		f.input('src_dport', '', s?.src_dport || '', { placeholder: '8080', validate: (v) => set.vPort(v, true) });
		f.head(_('Action'));
		f.radios('action', '', 'fwd', [ [ 'fwd', _('Forward') ] ]);
		f.head(_('Destination'));
		f.input('dest_ip', _('Forward IP'), s?.dest_ip || '', { placeholder: '192.168.1.20', validate: (v) => set.vIp(v, true) });
		f.input('dest_port', _('Forward Port'), s?.dest_port || '', { placeholder: _('same'), validate: (v) => set.vPort(v) });
		f.head('');
		f.radios('family', _('IP Version'), 'ipv4', [ [ 'any', _('Both'), NA ], [ 'ipv4', 'IPv4' ], [ 'ipv6', 'IPv6', NA ] ], { help: _('Port forwarding (DNAT) applies to IPv4.') });
		f.radios('proto', _('Protocol'), s ? fw.protoKey(s) : fw.PROTO_DEFAULT, FWD_PROTO);
		f.fold();
		f.select('dest', _('Destination Zone'), s ? (s.dest ?? '') : 'lan', [ [ '', _('Automatic') ] ].concat(zones), { adv: true });

		this.host(s, s ? (s.name || _('Port Forward')) : _('Create New Port Forward'), f, (v) => {
			const sid = s ? s['.name'] : uci.add('firewall', 'redirect');
			const put = (k, val) => set.put('firewall', sid, k, val);

			put('name', v.name);
			put('enabled', v.enabled ? (s?.enabled == '1' ? '1' : null) : '0');
			put('target', s && !s.target ? null : 'DNAT');
			put('src', v.src);
			put('dest', v.dest || null);
			put('proto', fw.protoVal(s, v.proto));
			put('src_dport', v.src_dport);
			put('dest_ip', v.dest_ip);
			put('dest_port', v.dest_port);
			put('src_ip', v.src_kind == 'ip' ? v.src_ip.split(/\s+/).filter(Boolean) : []);

			if (!s) put('family', 'ipv4');
		}, s ? () => uci.remove('firewall', s['.name']) : null);
	},

	/*
	 * A policy-based route (network rule / rule6). The section type is the IP
	 * version, so an existing rule keeps it. Options without a field here
	 * (invert, tos, uidrange...) are listed and never written.
	 */
	editPbr(s) {
		const f = new set.Form();
		const six = (v) => v.family == 'rule6';
		const nets = uci.sections('network', 'interface').map((i) => i['.name']);
		const ifaces = (cur) => [ [ '', _('Any') ] ].concat([ ...new Set(nets.concat(cur || [])) ].map((n) => [ n, data.netLabel(n) ]));
		const tables = [ 'route', 'route6' ].flatMap((t) => uci.sections('network', t).map((r) => r.table))
			.concat([ 'rule', 'rule6' ].flatMap((t) => uci.sections('network', t).map((r) => r.lookup)),
				uci.sections('network', 'interface').flatMap((i) => [ i.ip4table, i.ip6table ])).filter((t) => !data.isMainTable(t));
		/* goto, no action at all, or one not offered here: kept unless another is picked */
		const act0 = !s ? 'unicast' : s.action || (s.goto != null ? 'goto' : s.lookup != null ? 'unicast' : 'none');
		const actions = PBR_ACTIONS.some(([ k ]) => k == act0) ? PBR_ACTIONS : PBR_ACTIONS.concat([ [ act0,
			act0 == 'goto' ? _('Go to rule %s').format(s.goto) : act0 == 'none' ? _('Unspecified') : act0 ] ]);
		const has = (o, keys) => keys.some((k) => o?.[k]);
		const restricted = (o) => o?.in || o?.out || [ o?.src, o?.dest ].some((p) => p && !/\/(0|0\.0\.0\.0)$/.test(p)) ||
			o?.mark && Number(o.mark.split('/')[1] ?? o.mark) !== 0;
		const autoPriority = () => uci.sections('network', s['.type'])
			.filter((r) => r.disabled != '1' || r['.name'] == s['.name']).findIndex((r) => r['.name'] == s['.name']) + 1;
		const kept = Object.keys(s || {}).filter((k) => k[0] != '.' && !PBR_EDITED.includes(k));
		/* netifd reads a prefix length with a leading 0 as octal, and widens a netmask with gaps */
		const vBits = (bits, v6) => /^(0|[1-9]\d{0,2})$/.test(bits) ? +bits <= (v6 ? 128 : 32) :
			!v6 && data.IP4.test(bits) && set.bits2mask(set.mask2bits(bits)) === bits;
		const vPrefix = (v, all) => {
			const [ , ip, bits ] = /^([^/]+)(?:\/(.+))?$/.exec(v) || [];

			if (!v) return null;
			if (data.isIp(ip) && data.isIp6(ip) != six(all)) return six(all) ? _('An IPv6 rule needs an IPv6 address.') : _('An IPv4 rule needs an IPv4 address.');

			return data.isIp(ip) && (bits == null || vBits(bits, six(all))) ? null :
				_('Enter an address or subnet, e.g. %s.').format(six(all) ? '2001:db8::/64' : '192.168.20.0/24');
		};
		/* netifd reads a leading 0 as octal, so it is refused in every number */
		const u32 = (v) => /^(0x[0-9a-f]+|0|[1-9]\d*)$/i.test(v) && +v <= 0xffffffff;

		f.input('name', _('Name'), s?.name || '');
		f.check('enabled', _('Enabled'), s ? s.disabled != '1' : true, null, {
			validate: (enabled) => {
				if (!enabled || s?.disabled != '1') return null;
				const pos = autoPriority();
				const invalid = uci.sections('network', s['.type']).filter((r) => r.disabled != '1')
					.some((r, i) => i + 1 >= pos && !r.priority && +r.goto == i + 2);
				return invalid ? _('Enabling this rule would stop a later Go to rule from jumping forward. Set its priority first.') : null;
			}
		});
		f.radios('family', _('IP Version'), s?.['.type'] || 'rule', [ [ 'rule', 'IPv4', !!s ], [ 'rule6', 'IPv6', !!s ] ],
			{ help: s ? _('An existing rule keeps its IP version. The other version needs its own rule.') : _('A rule routes only this IP version. The other version needs its own rule.') });

		f.head(_('Match'));
		f.select('in', _('Incoming interface'), s?.in || '', ifaces(s?.in));
		f.input('src', _('Source'), s?.src || '', { placeholder: _('Any'), validate: vPrefix });
		f.input('dest', _('Destination'), s?.dest || '', { placeholder: _('Any'), validate: vPrefix });

		f.head(_('Action'));
		f.radios('action', '', act0, actions, { help: _('Blackhole drops traffic silently. Unreachable and Prohibit answer with an error.'),
			/* an unchanged catch-all block stays editable: earlier rules may make it safe */
			validate: (v, all) => [ 'blackhole', 'unreachable', 'prohibit' ].includes(v) && !restricted(all) && !has(s, PBR_KEPT_MATCH) &&
				(v != act0 || restricted(s) || all.enabled && (s?.disabled == '1' || all.priority != (s?.priority || ''))) ? _('Add a condition to match. Blocking all traffic would cut off the router.') : null });
		f.select('lookup', _('Routing table'), s?.lookup || '', [ [ '', _('Select a table') ], [ 'main', _('Main') ] ]
			.concat([ ...new Set(tables.concat(s?.lookup || [])) ].filter((t) => t != 'main').map((t) => [ t, t ]), [ [ '+', _('Other') ] ]), {
			show: (v) => v.action == 'unicast', validate: (v) => v ? null : _('Select a routing table.'),
			help: _('Without a matching route in this table, traffic continues to later rules and the main table. To block it instead, add a Blackhole or Unreachable rule with the same match and a higher priority number.') });
		f.input('table', _('Table number or name'), '', { show: (v) => v.action == 'unicast' && v.lookup == '+', placeholder: '100',
			validate: (v) => /^[a-z_][\w.-]*$/i.test(v) || u32(v) && +v > 0 ? null : _('Enter a table number from 1 to 4294967295, or a name.'),
			help: _('A name must already be listed in /etc/iproute2/rt_tables.') });
		f.input('priority', _('Priority'), s?.priority || '', { placeholder: _('Auto'),
			/* the kernel refuses a goto that does not jump forward */
			validate: (v, all) => s?.goto != null && all.action == act0 && (v ? +v : autoPriority()) >= +s.goto ? _('Enter a number lower than %s, the rule this one goes to.').format(s.goto) :
				!v || v === s?.priority || /^(0|[1-9]\d{0,4})$/.test(v) && +v <= 32765 ? null : _('Enter a number from 0 to 32765.'),
			help: _('Lower numbers run first. Auto uses the position in the list (1, 2, ...), usually ahead of numbered rules.') });

		if (kept.length)
			f.text(_('Other options'), kept.map((k) => `${k}: ${s[k]}`).join(', '), { help: _('Kept as is.') });

		f.fold();
		f.advOpen = has(s, [ 'out', 'mark' ]);
		f.select('out', _('Outgoing interface'), s?.out || '', ifaces(s?.out), { adv: true, help: _('Matches only traffic from programs on the router that are bound to this interface.') });
		f.input('mark', _('Firewall mark'), s?.mark || '', { adv: true, placeholder: '0x1/0xff',
			validate: (v) => !v || v.split('/').length <= 2 && v.split('/').every(u32) ? null : _('Enter a mark, optionally with a mask, e.g. 0x1 or 0x1/0xff.') });

		this.host(s, s ? (s.name || _('Routing Rule')) : _('Create Routing Rule'), f, (v) => {
			const sid = s ? s['.name'] : uci.add('network', v.family);
			const put = (k, val) => set.put('network', sid, k, val);

			[ 'name', 'priority', ...PBR_MATCH ].forEach((k) => put(k, v[k]));
			put('disabled', v.enabled ? (s?.disabled == '1' ? null : s?.disabled) : '1');

			if (v.action != act0) {
				put('action', v.action == 'unicast' ? null : v.action);
				/* the kernel refuses a goto next to another action */
				put('goto', null);
				/* netifd still resolves a leftover table, and drops the rule if it is unknown */
				if (v.action != 'unicast') put('lookup', null);
			}

			if (v.action == 'unicast') put('lookup', v.lookup == '+' ? v.table : v.lookup);
		}, s ? () => uci.remove('network', s['.name']) : null);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
