'use strict';
'require view';
'require dom';
'require rpc';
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
 * records, policy-based routes, static routes and (when miniupnpd /
 * luci-app-upnp is installed) read-only active UPnP / NAT-PMP leases,
 * with 11.1's filter column (Policy Type, Action, Protocols, Source,
 * Destination, Interface). Firewall rules, port forwards and DNS records
 * open their editors in the drawer; edits are staged as UCI. Replaces
 * Firewall & Security (admin/settings/security). Licensed to the public
 * under the Apache License 2.0.
 */

/* Read-only UPnP lease status (luci-app-upnp). Intentionally never calls
   delete_rule, which deletes by positional index and can race. */
const callUpnpStatus = rpc.declare({ object: 'luci.upnp', method: 'get_status', reject: true });

/* the fw4 rule helpers are cortex/fw.js's (enabled, protocol), the list
   splitter data.js's */
const on = fw.on;
const list = data.splitList;
/* a port forward matches TCP, UDP or both */
const FWD_PROTO = fw.PROTO.filter(([ k ]) => k == fw.PROTO_DEFAULT || k == 'tcp' || k == 'udp');
const TYPES = [ [ 'all', _('All Policies') ], [ 'dns', _('DNS Records') ], [ 'rule', _('Firewall') ], [ 'nat', _('NAT Rules') ],
	[ 'pbr', _('Policy routing') ], [ 'redirect', _('Port Forwarding') ], [ 'route', _('Static Routes') ], [ 'upnp', _('UPnP Leases') ] ];
const FACETS = [ [ 'action', _('Action') ], [ 'proto', _('Protocols') ], [ 'src', _('Source') ], [ 'dst', _('Destination') ], [ 'iface', _('Interface') ] ];
const SCOPE_NOTE_TYPES = new Set([ 'all', 'rule', 'redirect', 'nat', 'upnp' ]);

async function routeAllowed(path) {
	if (typeof ui == 'undefined' || !ui.menu?.load) return true;
	try {
		const tree = await ui.menu.load();
		const node = path.reduce((n, k) => n?.children?.[k], tree);
		return !!node && node.satisfied !== false;
	} catch (e) { return false; }
}

function fmtPort(v) {
	if (typeof v !== 'number' && typeof v !== 'string') return '';
	if (typeof v === 'string' && !v.trim()) return '';
	const n = Number(v);
	return Number.isInteger(n) && n >= 1 && n <= 65535 ? String(n) : '';
}

function fmtExpires(v) {
	if (typeof v !== 'number' && typeof v !== 'string') return '—';
	if (typeof v === 'string' && !v.trim()) return '—';
	const n = Number(v);
	if (!Number.isFinite(n) || n <= 0) return '—';
	return typeof data.fmtDuration == 'function' ? data.fmtDuration(n) : `${Math.floor(n)}s`;
}

/* OpenWrt miniupnpd init script uses: config_get_bool enabled config enabled 1 */
function parseUpnpEnabled(v) {
	if (v == null || v === '') return true;
	if (typeof v == 'boolean') return v;
	const s = String(v).trim().toLowerCase();
	if ([ '0', 'off', 'false', 'no', 'disabled' ].includes(s)) return false;
	if ([ '1', 'on', 'true', 'yes', 'enabled' ].includes(s)) return true;
	return true;
}

function clientHint(intaddr, rawHint) {
	const hint = typeof rawHint == 'string' ? rawHint.trim() : '';
	if (hint && hint !== intaddr) return hint;
	if (!intaddr) return '';

	const host = (uci.sections('dhcp', 'host') || []).find((s) => s && s.ip == intaddr && s.name);
	if (host) return String(host.name).trim();

	const domRec = (uci.sections('dhcp', 'domain') || []).find((s) => s && s.ip == intaddr && s.name);
	return domRec ? String(domRec.name).trim() : '';
}

function parseUpnp(status) {
	const rpcOk = !!(status && typeof status == 'object' && !Array.isArray(status) && Array.isArray(status.rules));
	const cfgs = uci.sections('upnpd', 'upnpd') || [];
	const cfg = cfgs.find((s) => s && s['.name'] === 'config') || cfgs[0] || null;
	const enabled = cfg ? parseUpnpEnabled(cfg.enabled) : null;
	const raw = rpcOk ? status.rules : [];
	const leases = [];

	raw.forEach((r, idx) => {
		if (!r || typeof r != 'object') return;
		const proto = typeof r.proto == 'string' ? r.proto.trim().toUpperCase() : '';
		const extport = fmtPort(r.extport);
		const intaddr = typeof r.intaddr == 'string' ? r.intaddr.trim() : '';
		const intport = fmtPort(r.intport);
		const descr = typeof r.descr == 'string' ? r.descr.trim() : '';

		if (!extport && !intaddr && !intport && !descr) return;

		const hostHint = clientHint(intaddr, r.host_hint);
		const intTarget = intaddr && intport ? `${intaddr}:${intport}` : (intaddr || (intport ? `:${intport}` : '—'));
		const num = r.num != null && Number.isInteger(Number(r.num)) && Number(r.num) >= 0 ? Number(r.num) : idx + 1;

		leases.push({
			num, proto, extport, intaddr, intport, intTarget, hostHint, descr,
			name: descr || (extport ? _('UPnP port %s').format(extport) : _('UPnP lease')),
			expiresText: fmtExpires(r.expires)
		});
	});

	return {
		available: rpcOk || !!cfg,
		rpcOk,
		enabled,
		extIface: list(cfg?.external_iface)[0] || 'wan',
		intIface: list(cfg?.internal_iface)[0] || 'lan',
		leases
	};
}

function rowSearchText(r) {
	return [
		r.name, r.sub, r.action, r.proto, r.srcZone, r.dstZone, r.iface,
		r.priority != null ? String(r.priority) : '',
		...(r.src || []), ...(r.dst || []), ...(r.dport || []),
		r.hostHint, r.extport, r.intaddr, r.intport, r.intTarget, r.descr
	].filter(Boolean).join(' ').toLowerCase();
}

return view.extend({
	load() {
		return Promise.all([
			fw.load(),
			set.quiet(uci.load('dhcp'), null),
			callUpnpStatus ? L.resolveDefault(callUpnpStatus(), null) : Promise.resolve(null),
			L.resolveDefault(uci.load('upnpd'), null),
			routeAllowed([ 'admin', 'services', 'upnp' ])
		]).then(([ m, , upnpStatus, , upnpRoute ]) => [ m, upnpStatus, upnpRoute ]);
	},

	render(loaded) {
		const [ m, upnpStatus, upnpRoute ] = Array.isArray(loaded) ? loaded : [ loaded, null, false ];

		this.m = m;
		this.upnp = parseUpnp(upnpStatus);
		this.upnpRoute = !!upnpRoute;
		this.type = location.hash === '#rules' ? 'pbr' : (location.hash === '#upnp' && this.upnp.available) ? 'upnp' : 'all';
		this.defs = true;
		this.sel = {};
		this.query = '';
		this.pg = {};
		this.newBtn = E('button', { 'type': 'button', 'class': 'btn u-pt-new', 'click': () => {
			if (this.type === 'pbr') location.href = L.url('admin/network/routes');
			else if (this.type === 'upnp' && this.upnpRoute) location.href = L.url('admin/services/upnp');
			else this.create();
		} });
		this.searchInput = E('input', { 'type': 'search', 'placeholder': _('Search policies'), 'aria-label': _('Search policies'),
			'input': () => { this.query = this.searchInput.value.trim().toLowerCase(); this.pg.page = 0; this.list(); } });
		this.searchBox = E('label', { 'class': 'u-search' }, [ cui.icon('search'), this.searchInput ]);
		this.sideFilters = E('div', { 'class': 'u-pt-filters' });
		this.main = E('div', { 'class': 'u-pt-main' });
		this.root = E('div', { 'class': 'u-set u-pt' }, [
			E('div', { 'class': 'u-pt-side' }, [ this.newBtn, this.searchBox, this.sideFilters ]),
			this.main
		]);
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
			open: p.kind == 'rule' ? () => fw.editRule(this.root, m, p.s, null, back) : p.kind == 'redirect' ? () => this.editFwd(p.s)
				: () => location.href = L.url('admin/settings/policy/zones') + fw.pairHash(p.src, p.dest)
		}));

		m.zones().filter((z) => z.masq == '1').forEach((z) => out.push({ type: 'nat', sub: _('Masquerade NAT'), builtin: true, enabled: true,
			name: _('Masquerade to %s').format(m.label(z.name)), action: fw.ACTION.SNAT, proto: _('All'), srcZone: '', src: list(z.masq_src),
			dstZone: m.label(z.name), dst: list(z.masq_dest), dport: [], iface: nets(z.name), open: go('admin/settings/policy/zones') }));

		uci.sections('firewall', 'nat').concat(uci.sections('firewall', 'redirect').filter((s) => (s.target || '').toUpperCase() == 'SNAT')).forEach((s) => {
			const t = (s.target || (s['.type'] == 'nat' ? 'SNAT' : 'DNAT')).toUpperCase();

			out.push({ type: 'nat', sub: t == 'MASQUERADE' ? _('Masquerade NAT') : _('Source NAT'), name: s.name || s['.name'], enabled: on(s),
				action: fw.ACTION[t == 'MASQUERADE' ? 'SNAT' : t] || t, proto: s.proto ? m.protoText(s) : _('All'), srcZone: s.src ? m.label(s.src) : '',
				src: list(s.src_ip), dstZone: s.dest ? m.label(s.dest) : '', dst: list(s.dest_ip), dport: list(s.dest_port),
				iface: s.device || (s.src ? nets(s.src) : ''), open: go(s['.type'] == 'nat' ? 'admin/network/firewall/snats' : 'admin/network/firewall/forwards') });
		});

		uci.sections('dhcp', 'domain').concat(uci.sections('dhcp', 'cname')).forEach((s) => {
			const cname = s['.type'] == 'cname';
			const to = cname ? s.target : s.ip;

			out.push({ type: 'dns', sub: cname ? _('DNS Alias (CNAME)') : String(to || '').indexOf(':') >= 0 ? _('DNS Host (AAAA)') : _('DNS Host (A)'),
				name: (cname ? s.cname : s.name) || s['.name'], enabled: true, action: _('Resolve'), proto: '', srcZone: '', src: [], dstZone: '',
				dst: list(to), dport: [], iface: '', open: cname ? go('admin/network/dhcp') : () => this.editDns(s) });
		});

		for (const family of ['rule', 'rule6']) {
			const rules = uci.sections('network', family).slice().sort((a, b) => (a.priority ?? Infinity) - (b.priority ?? Infinity));
			for (const s of rules) {
				const action = s.action || (s.goto != null ? _('Go to rule %s').format(s.goto) :
					s.lookup == null ? _('Unspecified') : data.isMainTable(s.lookup) ? _('Main table') : _('Table %s').format(s.lookup));
				out.push({ type: 'pbr', sub: family === 'rule6' ? _('IPv6 rule') : _('IPv4 rule'),
					name: s.name || (s.priority != null ? _('Priority %s').format(s.priority) : _('Routing rule')),
					priority: s.priority, label: s.name, enabled: s.disabled != '1', action: action === 'prohibit' ? _('Prohibit') : action,
					proto: s.ipproto || _('All'), srcZone: '', src: list(s.src), dstZone: '', dst: list(s.dest),
					dport: list(s.dport || s.dest_port), iface: [s.in && _('From %s').format(data.netLabel(s.in)),
						s.out && _('To %s').format(data.netLabel(s.out))].filter(Boolean).join(' · '),
					open: go('admin/network/routes') });
			}
		}

		uci.sections('network', 'route').concat(uci.sections('network', 'route6')).forEach((s) => {
			const dst = s.target ? (s.netmask && s.target.indexOf('/') < 0 ? `${s.target}/${set.mask2bits(s.netmask)}` : s.target) : _('Any');

			out.push({ type: 'route', sub: _('Static Route'), name: dst, enabled: s.disabled != '1', action: s.gateway ? _('Route via %s').format(s.gateway) : _('Route'),
				proto: _('All'), srcZone: '', src: [], dstZone: '', dst: [ dst ], dport: [], iface: data.netLabel(s.interface || ''),
				open: () => location.href = `${L.url('admin/settings/policy/routing')}#route=${encodeURIComponent(s['.name'])}` });
		});

		const upnp = this.upnp;
		if (upnp?.leases?.length) {
			const extZone = (typeof set.zoneOf == 'function' && set.zoneOf(upnp.extIface)?.name) || 'wan';
			const intZoneDefault = (typeof set.zoneOf == 'function' && set.zoneOf(upnp.intIface)?.name) || 'lan';
			const extLabel = m.label ? m.label(extZone) : extZone;
			const ifaceLabel = upnp.extIface ? data.netLabel(upnp.extIface) : nets(extZone);

			upnp.leases.forEach((lease) => {
				const dstZoneName = (lease.intaddr && m.zoneOfIp?.(lease.intaddr)) || intZoneDefault;
				const dstZone = m.label ? m.label(dstZoneName) : dstZoneName;
				const dport = lease.extport && lease.intport && lease.extport != lease.intport
					? `${lease.extport} → ${lease.intport}`
					: (lease.extport || lease.intport);
				const targetDisplay = lease.hostHint ? `${lease.intTarget} (${lease.hostHint})` : lease.intTarget;
				const dstDisplay = lease.hostHint && lease.intaddr ? `${lease.intaddr} (${lease.hostHint})` : (lease.intaddr || lease.intTarget);

				out.push({
					type: 'upnp',
					sub: _('UPnP Lease'),
					name: lease.name,
					enabled: true,
					action: fw.ACTION?.DNAT || _('Forward'),
					proto: lease.proto,
					srcZone: extLabel,
					src: [],
					dstZone,
					dst: lease.intaddr ? [ lease.intaddr ] : [],
					dport: dport ? [ dport ] : [],
					iface: ifaceLabel,
					extport: lease.extport,
					intaddr: lease.intaddr,
					intport: lease.intport,
					intTarget: lease.intTarget,
					targetDisplay,
					dstDisplay,
					hostHint: lease.hostHint,
					descr: lease.descr,
					expiresText: lease.expiresText,
					lease,
					open: () => this.viewUpnp(lease, { srcZone: extLabel, dstZone, iface: ifaceLabel })
				});
			});
		}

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
		const upnpView = this.type === 'upnp';
		const upnpAvailable = !!this.upnp?.available;

		const matchesQuery = (r) => !this.query || rowSearchText(r).indexOf(this.query) >= 0;
		const typed = all.filter((r) => (this.type == 'all' || r.type == this.type) && matchesQuery(r));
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
		const nUpnp = n('upnp');
		const upnpEmpty = nUpnp
			? _('No matching UPnP leases.')
			: this.upnp?.enabled === false
				? _('UPnP is disabled. No active port mappings.')
				: this.upnp?.rpcOk === false
					? (this.upnpRoute
						? _('UPnP status is currently unavailable.')
						: _('Install luci-app-upnp to view active UPnP leases.'))
					: this.upnp?.enabled === true
						? _('UPnP is enabled, with no active port mappings.')
						: _('No active UPnP port mappings.');
		const upnpNotice = this.type === 'redirect' && nUpnp > 0
			? E('div', { 'class': 'u-sinfo' }, [ cui.icon('info'), E('span', {}, [
				_('%d active UPnP lease(s) also forward ports from WAN.').format(nUpnp), ' ',
				E('button', { 'type': 'button', 'class': 'u-link', 'click': () => { this.type = 'upnp'; this.sel = {}; redraw(); } }, [ _('View UPnP Leases') ])
			]) ])
			: '';
		const scopeNote = SCOPE_NOTE_TYPES.has(this.type)
			? set.info(this.upnp?.rpcOk
				? _('Shows UCI firewall rules, port forwards, and active UPnP leases. Custom non-UCI nftables rules are not shown.')
				: _('Shows UCI firewall rules and port forwards. Custom non-UCI nftables rules are not shown.'))
			: '';
		const hasFilter = this.type !== 'all' || !!this.query || Object.values(this.sel).some((s) => s.size);

		this.newBtn.textContent = routing ? _('Edit rules in LuCI') : (upnpView && this.upnpRoute) ? _('Manage UPnP in LuCI') : _('Create New Policy');

		dom.content(this.sideFilters, [
			routing || upnpView || !defs ? '' : E('label', { 'class': 'u-check u-pt-defs' }, [ E('input', { 'type': 'checkbox', 'checked': this.defs ? '' : null,
				'change': (ev) => { this.defs = ev.target.checked; redraw(); } }), E('span', {}, [ _('View Default Policies (%d)').format(defs) ]) ]),
			cui.group('pt-type', _('Policy Type'), E('div', { 'role': 'radiogroup', 'aria-label': _('Policy Type') },
				TYPES.filter(([ k ]) => k === 'all' || k === 'pbr' || (k === 'upnp' ? upnpAvailable : (k === this.type || n(k)))).map(radio))),
			...FACETS.map(facet),
			E('button', { 'type': 'button', 'class': 'u-link u-pt-clear', 'disabled': hasFilter ? null : '',
				'click': () => { this.type = 'all'; this.sel = {}; this.query = ''; if (this.searchInput) this.searchInput.value = ''; redraw(); } }, [ _('Clear Filters') ])
		]);

		dom.content(this.main, [
			upnpNotice,
			routing ? set.table([
				[ _('Priority'), r => r.priority ?? _('Auto') ],
				[ _('Rule'), r => [r.label, r.sub, !r.enabled && _('Disabled')].filter(Boolean).join(' · ') ],
				[ _('Interface'), r => r.iface || _('Any') ],
				[ _('Source'), r => many(r.src) ],
				[ _('Destination'), r => many(r.dst) ],
				[ _('Action'), r => r.action ],
				[ _('Protocol'), r => r.proto ],
				[ _('Destination port'), r => many(r.dport) ]
			], shown, r => r.open(), n('pbr') ? _('No matching routing rules.') : _('No routing rules configured.'))
			: upnpView ? set.table([
				[ _('Description'), (r) => E('span', { 'class': 'u-sc-name' }, [ r.name ]) ],
				[ _('Protocol'), (r) => r.proto || '—' ],
				[ _('External Port'), (r) => r.extport || '—' ],
				[ _('Internal Target'), (r) => r.targetDisplay || '—' ],
				[ _('Expires'), (r) => r.expiresText ]
			], shown, (r) => r.open(), upnpEmpty)
			: set.table([
				[ _('Name'), (r) => E('span', { 'class': `u-sc-name${r.enabled ? '' : ' u-muted'}` }, [ r.name ]) ],
				[ _('Policy Type'), (r) => r.sub ],
				[ _('Action'), (r) => r.action ],
				[ _('Protocol'), (r) => r.proto || '-' ],
				[ _('Src. Zone'), (r) => r.srcZone || '-' ],
				[ _('Source'), (r) => r.type == 'dns' ? '-' : many(r.src) ],
				[ _('Dst. Zone'), (r) => r.dstZone || '-' ],
				[ _('Destination'), (r) => r.type == 'upnp' ? (r.dstDisplay || '-') : many(r.dst) ],
				[ _('Dst. Port'), (r) => r.type == 'dns' ? '-' : many(r.dport) ],
				[ _('Interface'), (r) => r.iface || '-' ]
			], shown, (r) => r.open(), _('No matching policies.')),
			foot,
			scopeNote,
			routing ? set.links([ [ _('Routing table'), L.url('admin/settings/policy/routing') ], [ _('Internet connections'), L.url('admin/settings/internet') ] ])
			: upnpView ? set.links([ this.upnpRoute ? [ _('Manage UPnP in LuCI'), L.url('admin/services/upnp') ] : null, [ _('Internet connections'), L.url('admin/settings/internet') ], [ _('Port forwards in LuCI'), L.url('admin/network/firewall/forwards') ] ])
			: set.links([ [ _('Zones'), L.url('admin/settings/policy/zones') ], [ _('Firewall rules in LuCI'), L.url('admin/network/firewall/rules') ], upnpAvailable && this.upnpRoute ? [ _('UPnP in LuCI'), L.url('admin/services/upnp') ] : null ])
		]);
	},

	/* Read-only detail drawer for a dynamic UPnP / NAT-PMP / PCP lease. */
	viewUpnp(lease, meta) {
		const rows = [
			[ _('Description'), lease.descr || _('Not specified') ],
			[ _('Protocol'), lease.proto || '—' ],
			[ _('External Port'), lease.extport || '—' ],
			[ _('Internal Target'), lease.intTarget || '—' ],
			[ _('Client'), lease.hostHint || null ],
			[ _('Source Zone'), meta?.srcZone || null ],
			[ _('Destination Zone'), meta?.dstZone || null ],
			[ _('Interface'), meta?.iface || null ],
			[ _('Remaining Lease'), lease.expiresText ]
		];

		cui.drawer(lease.name, () => E('div', { 'class': 'u-pt-upnp-detail' }, [
			set.info(_('Dynamic UPnP / NAT-PMP lease created automatically by a client, not a static UCI port forward. This view is read-only.')),
			...cui.kv(rows),
			set.links([
				this.upnpRoute ? [ _('Manage UPnP in LuCI'), L.url('admin/services/upnp') ] : null,
				[ _('Internet connections'), L.url('admin/settings/internet') ]
			])
		]));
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
				pick('route', _('Routing rule (LuCI)'), () => location.href = L.url('admin/network/routes')),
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

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
