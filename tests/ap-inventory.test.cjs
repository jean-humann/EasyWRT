const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

function page(name) {
	const code = fs.readFileSync(path.join(__dirname, '../overlay/www/luci-static/resources/view/cortex', name + '.js'), 'utf8');
	const identity = x => x;
	const env = {
		ui: { showModal: (_, body) => { env.location.modal = body; }, hideModal() {} },
		view: { extend: identity }, _: identity, L: { url: identity },
		E: (tag, attrs, children) => ({ tag, attrs, children }),
		dom: { content: (node, children) => { node.children = children; } },
		cui: { section: (title, rows) => ({ title, rows }), kv: identity, note: (text) => ({ note: text }) },
		data: { fmtBytes: String, fmtDuration: String, linkSpeed: (n) => n ? n + ' Mb/s' : null,
			BAND: { '2g': '2g', '5g': '5g', '6g': '6g' },
			ago: (t) => t + 's ago', signalLevel: (d) => d >= -70 ? { word: 'Good', tone: 'ok' } : { word: 'Weak', tone: 'warn' } },
		location: { pathname: '/ports', hash: '' },
		history: { replaceState: (_, __, hash) => { env.location.hash = hash; } }
	};
	const view = new Function(...Object.keys(env), code)(...Object.values(env));
	return Object.assign(view, {
		snap: { aps: [{ id: 'a:1', name: 'Office', online: true, clients: [{}],
			ports: [{ device: 'lan1', up: true, rx_bytes: 14 }], uplink: { peer: 'maybe', confirmed: false } }] },
		panel: { open(title, tabs) { this.tabs = tabs; }, close() { this.tabs = []; } },
		table: { select(id) { this.selected = id; }, opts: {} }, location: env.location,
		selector: {}, notice: {}, timeline: { node: { style: {} } }, localPorts: [{ device: 'lan1' }]
	});
}

test('gateway flashing stays separate and requires permission and explicit review', () => {
	const v = page('devices');
	const router = { id: 'self', online: true };
	v.row = () => router;
	v.flash = { readonly: true };
	v.reviewFirmware();
	assert.equal(v.location.modal, undefined);
	v.flash = {};
	v.reviewFirmware();
	assert.equal(v.location.href, undefined);
	const proceed = () => v.location.modal.at(-1).children.at(-1).attrs.click();
	router.online = false;
	proceed();
	assert.equal(v.location.href, undefined);
	router.online = true;
	proceed();
	assert.equal(v.location.href, 'admin/system/flash');
});

test('only verified, writable, online APs with unchanged firmware can be selected', () => {
	const v = page('devices');
	const release = { current: '25.12.6', board: 'vendor,ap', target: 'mediatek/filogic', latest: '25.12.7' };
	v.row = () => ({ id: 'self', online: true, ...release });
	v.updates = new Map([['self', release], ['ap:a:1', release]]);
	const ap = { ...v.snap.aps[0], source: 'native', version: release.current, target: release.target, board: release.board, upgrade: 'ready' };
	v.snap.aps = [ap];
	v.snap.sshReady = true;
	assert.ok(!v.inventory()[1].selectable);
	v.manageAPs = true;
	assert.ok(!v.inventory()[0].selectable);
	assert.equal(v.inventory()[1].selectable, true);
	for (const change of [{online:false}, {pending:true}, {source:'usteer'}, {board:'other'}, {target:'other'},
		{version:'25.12.7'}, {upgrade:'running'}, {upgrade:'readonly'}]) {
		v.snap.aps = [{...ap, ...change}];
		assert.ok(!v.inventory()[1].selectable);
	}
	v.snap.aps = [ap];
	v.stale = true;
	assert.ok(v.inventory().every(row => !row.selectable));
});

test('device inventory keeps AP overview separate from router settings across refresh', () => {
	const v = page('devices');
	v.row = () => ({ id: 'self' });
	const rows = v.inventory();
	assert.deepEqual(rows.map(d => d.id), ['self', 'ap:a:1']);
	assert.equal(rows[1].clients, '1');
	assert.equal(rows[1].parent, null);
	v.open(rows[1].id);
	assert.equal(v.location.hash, '#device=ap%3Aa%3A1');
	v.open(v.table.selected, true);
	assert.deepEqual(v.panel.tabs.map(t => t.id), ['overview', 'wifi', 'logs', 'backups']);
	v.snap.aps = [];
	v.open(v.table.selected, true);
	assert.deepEqual(v.panel.tabs, []);
	v.open('self');
	assert.ok(v.panel.tabs.some(t => t.id === 'settings'));
});

test('AP details show reported stats, radios, clients, ports, connection and conflicts', () => {
	const v = page('devices');
	const ap = { id: 'a:1', mac: '02:aa:bb:cc:dd:ee', name: 'Office', address: '192.168.1.2', port: 22,
		source: 'native', online: true, manage: true, version: '25.12.6', board: 'AX3000', updated: 120,
		stats: { uptime: 3600, memory: { total: 100, available: 40 }, load: [0.1, 0.2, 0.3],
			root: { used: 10, total: 100 }, tmp: { used: 1, total: 50 } },
		radios: [{ name: 'radio0', band: '2g', channel: 6, htmode: 'HT20', disabled: false,
			ssids: [{ ssid: 'Office Wi-Fi', disabled: false }] }],
		clients: [{ mac: '02:00:00:00:00:01', name: 'Laptop', ssid: 'Office Wi-Fi', channel: 6, signal: -52, rx_rate: 433000 },
			{ mac: '02:00:00:00:00:02', name: 'Phone', ssid: 'Office Wi-Fi', channel: 6, signal: -78 }],
		ports: [{ device: 'lan1', label: 'lan1', up: true, speed: 1000, rx_bytes: 14, tx_bytes: 7 }],
		uplink: { confirmed: true, kind: 'ethernet', device: 'lan1', peer: '02:aa:bb:cc:dd:ef' } };
	const peer = { id: 'a:2', name: 'Hall', online: true, source: 'native',
		radios: [{ name: 'radio0', band: '2g', channel: 6, htmode: 'HT20', disabled: false, ssids: [] }] };
	v.snap = { aps: [ap, peer], radios: [], board: { hostname: 'Gateway' } };
	const text = JSON.stringify(v.apOverview({ id: 'ap:a:1', ap, online: true, name: 'Office',
		model: 'AX3000', ip: '192.168.1.2', current: '25.12.6', clients: '2', uplink: 'ethernet' }));
	for (const expected of ['AX3000 · 192.168.1.2', '25.12.6', 'Uptime', 'Memory 60%', 'SSH · 192.168.1.2',
		'120s ago', 'ethernet · lan1 · 02:aa:bb:cc:dd:ef', 'HT20', 'Office Wi-Fi', 'Laptop',
		'-78 dBm', 'Weak', '433 Mbps', '1000 Mb/s', 'lan1', 'Channel 6: Hall'])
		assert.ok(text.includes(expected), expected);
	assert.equal(v.snap.aps.length, 2);
});

test('Auto radios use the live channel, and their clients keep their own band', () => {
	const source = fs.readFileSync(path.join(__dirname, '../overlay/www/luci-static/resources/cortex/accesspoints.js'), 'utf8');
	const { merge } = new Function('baseclass', 'rpc', source)({ extend: x => x }, { declare() {} });
	const radio = (name, band, channel) => ({ name, band, channel, disabled: false, ssids: [{ ssid: 'Home', disabled: false }] });
	const ap = (id, name) => ({ id, mac: '02:00:00:00:00:' + id, name, source: 'native', online: true, clients: [], ports: [],
		radios: [radio('radio0', '2g', null), radio('radio1', '5g', null)],
		hardware: { radios: [{ device: 'phy0', band: '2.4 GHz', channel: 6 }, { device: 'phy1', band: '5 GHz', channel: 36 }] } });
	// Reports made before clients had a band.
	const hall = { ...ap('10', 'Hall'), clients: [
		{ mac: '02:00:00:00:00:01', name: 'Laptop', ssid: 'Home', channel: 36, signal: -52 },
		{ mac: '02:00:00:00:00:02', name: 'Plug', ssid: 'Home', channel: 6, signal: -60 },
		{ mac: '02:00:00:00:00:03', name: 'Headset', ssid: 'Home', channel: 5, band: '6g', signal: -50 }] };
	const v = page('devices');
	v.row = () => ({ id: 'self' });
	v.snap = { ...merge({ aps: [hall, ap('20', 'Attic')] }), radios: [] };
	const d = v.inventory()[1];
	assert.deepEqual([d.ch2, d.ch5], ['6', '36']);
	const text = JSON.stringify(v.apOverview(d));
	for (const conflict of ['2.4 GHz Channel 6: Attic', '5 GHz Channel 36: Attic']) assert.ok(text.includes(conflict), conflict);
	const rows = [], walk = n => Array.isArray(n) ? n.forEach(walk) : n?.tag === 'tr' ? rows.push(n.children.map(c => c.children[0])) : n && typeof n === 'object' && walk(Object.values(n));
	walk(v.apOverview(d));
	for (const [name, band] of [['Laptop', '5 GHz'], ['Plug', '2.4 GHz'], ['Headset', '6 GHz']])
		assert.equal(rows.find(r => r[0] === name)[1], band);
	assert.deepEqual(rows.filter(r => /^radio/.test(r[1])).map(r => [r[2], r[5]]), [['6', '1'], ['36', '1']]);

	// Two 5 GHz radios on Auto: the report cannot tell them apart, and clients are not guessed onto the first one.
	const triple = { ...ap('30', 'Attic'), clients: [
		{ mac: '02:00:00:00:00:04', name: 'Phone', ssid: 'Home', channel: 149, band: '5g', signal: -55 } ] };
	triple.radios.push(radio('radio2', '5g', null));
	triple.hardware.radios.push({ device: 'phy2', band: '5 GHz', channel: 149 });
	const mergedTriple = merge({ aps: [triple] });
	assert.deepEqual(mergedTriple.aps[0].radios.map(r => r.channel), [6, null, null]);
	v.snap = { ...mergedTriple, radios: [] };
	const tripleRows = [];
	const collect = (n, out) => Array.isArray(n) ? n.forEach(x => collect(x, out)) : n?.tag === 'tr' ? out.push(n.children.map(c => c.children[0])) : n && typeof n === 'object' && collect(Object.values(n), out);
	collect(v.apOverview(v.inventory()[1]), tripleRows);
	assert.deepEqual(tripleRows.filter(r => /^radio/.test(r[1])).map(r => r[5]), ['0', '0', '0']);
	assert.equal(tripleRows.find(r => r[0] === 'Phone')[1], '5 GHz');

	// Legacy 6 GHz-only AP without client.band: channel 5 and 149 stay 6 GHz rather than 2.4 or 5 GHz.
	const only6 = { id: '35', mac: '02:00:00:00:00:35', name: 'Studio', source: 'native', online: true, ports: [],
		radios: [radio('radio0', '6g', 5)],
		clients: [
			{ mac: '02:00:00:00:00:05', name: 'VR', ssid: 'Home', channel: 5, signal: -50 },
			{ mac: '02:00:00:00:00:06', name: 'Deck', ssid: 'Home', channel: 149, signal: -52 } ] };
	assert.deepEqual(merge({ aps: [only6] }).aps[0].clients.map(c => c.band), ['6g', '6g']);

	// Shared SSID on 2.4 and 6 GHz with overlapping channel (fixed or 6 GHz Auto): keep band unknown rather than guessing 2g.
	const sharedFixed = { id: '37', mac: '02:00:00:00:00:37', name: 'Loft', source: 'native', online: true, ports: [],
		radios: [radio('radio0', '2g', 5), radio('radio1', '6g', 5)],
		clients: [
			{ mac: '02:00:00:00:00:08', name: 'Ambiguous', ssid: 'Home', channel: 5, signal: -55 },
			{ mac: '02:00:00:00:00:09', name: 'Known6', ssid: 'Home', channel: 5, band: '6g', signal: -50 } ] };
	assert.deepEqual(merge({ aps: [sharedFixed] }).aps[0].clients.map(c => c.band), [null, '6g']);

	const sharedAuto6 = { id: '38', mac: '02:00:00:00:00:38', name: 'Study', source: 'native', online: true, ports: [],
		radios: [radio('radio0', '2g', 5), radio('radio1', '6g', null)],
		clients: [
			{ mac: '02:00:00:00:00:0a', name: 'AmbiguousAuto', ssid: 'Home', channel: 5, signal: -58 },
			{ mac: '02:00:00:00:00:0b', name: 'Only6Ch', ssid: 'Home', channel: 37, signal: -54 } ] };
	assert.deepEqual(merge({ aps: [sharedAuto6] }).aps[0].clients.map(c => c.band), [null, '6g']);
	v.snap = { ...merge({ aps: [sharedAuto6] }), radios: [] };
	const autoRows = [];
	collect(v.apOverview(v.inventory()[1]), autoRows);
	assert.deepEqual(autoRows.filter(r => /^radio/.test(r[1])).map(r => [r[2], r[5]]), [['5', '0'], ['Auto', '1']]);
	assert.equal(autoRows.find(r => r[0] === 'AmbiguousAuto')[1], '-');
	assert.equal(autoRows.find(r => r[0] === 'Only6Ch')[1], '6 GHz');

	// 6 GHz primary channels are 1, 5, 9, ... 233, so channel 6 is unambiguously 2.4 GHz.
	const channel6 = { id: '41', mac: '02:00:00:00:00:41', name: 'Kitchen', source: 'native', online: true, ports: [],
		radios: [radio('radio0', '2g', 6), radio('radio1', '6g', null)],
		clients: [ { mac: '02:00:00:00:00:0d', name: 'Legacy6', ssid: 'Home', channel: 6, signal: -56 } ] };
	assert.deepEqual(merge({ aps: [channel6] }).aps[0].clients.map(c => c.band), ['2g']);
	v.snap = { ...merge({ aps: [channel6] }), radios: [] };
	const channel6Rows = [];
	collect(v.apOverview(v.inventory()[1]), channel6Rows);
	assert.deepEqual(channel6Rows.filter(r => /^radio/.test(r[1])).map(r => r[5]), ['1', '0']);
	assert.equal(channel6Rows.find(r => r[0] === 'Legacy6')[1], '2.4 GHz');

	// 6 GHz channel 2 (5935 MHz) overlaps 2.4 GHz channel 2, so keep it unknown.
	const channel2 = { id: '42', mac: '02:00:00:00:00:42', name: 'Hallway', source: 'native', online: true, ports: [],
		radios: [radio('radio0', '2g', 2), radio('radio1', '6g', null)],
		clients: [ { mac: '02:00:00:00:00:0e', name: 'Legacy2', ssid: 'Home', channel: 2, signal: -56 } ] };
	assert.deepEqual(merge({ aps: [channel2] }).aps[0].clients.map(c => c.band), [null]);
	v.snap = { ...merge({ aps: [channel2] }), radios: [] };
	const channel2Rows = [];
	collect(v.apOverview(v.inventory()[1]), channel2Rows);
	assert.deepEqual(channel2Rows.filter(r => /^radio/.test(r[1])).map(r => r[5]), ['0', '0']);
	assert.equal(channel2Rows.find(r => r[0] === 'Legacy2')[1], '-');

	// A fixed radio and an Auto radio on the same band can both carry the client.
	const sameBandAuto = { id: '39', mac: '02:00:00:00:00:39', name: 'Deck', source: 'native', online: true, ports: [],
		radios: [radio('radio0', '5g', 36), radio('radio1', '5g', null)],
		clients: [ { mac: '02:00:00:00:00:0c', name: 'SameBand', ssid: 'Home', channel: 36, band: '5g', signal: -57 } ] };
	v.snap = { ...merge({ aps: [sameBandAuto] }), radios: [] };
	const sameRows = [];
	collect(v.apOverview(v.inventory()[1]), sameRows);
	assert.deepEqual(sameRows.filter(r => /^radio/.test(r[1])).map(r => r[5]), ['0', '0']);
	assert.equal(sameRows.find(r => r[0] === 'SameBand')[1], '5 GHz');

	const overview = (report) => {
		v.snap = { ...merge({ aps: [report] }), radios: [] };
		const result = [];
		collect(v.apOverview(v.inventory()[1]), result);
		return result;
	};
	const sharedRows = overview(sharedAuto6);
	assert.equal(sharedRows.find(r => r[0] === 'AmbiguousAuto')[1], '-');
	assert.deepEqual(sharedRows.filter(r => /^radio/.test(r[1])).map(r => r[5]), ['0', '1']);
	const legacy = { ...only6, clients: only6.clients.slice(0, 1) };
	for (const [ssids, count] of [[[], '1'], [[{ ssid: 'Home', disabled: true }], '0']]) {
		const result = overview({ ...legacy, radios: [{ ...only6.radios[0], ssids }] });
		assert.equal(result.find(r => r[1] === 'radio0')[5], count);
		assert.equal(result.find(r => r[0] === 'VR')[1], '6 GHz');
	}

	const unrelated = { ...legacy, radios: [
		{ ...radio('radio0', '2g', 5), ssids: [{ ssid: 'Home', disabled: true }] },
		{ ...radio('radio1', '6g', null), ssids: [{ ssid: 'Guest' }] }] };
	assert.equal(merge({ aps: [unrelated] }).aps[0].clients[0].band, null);
	assert.deepEqual(overview(unrelated).filter(r => /^radio/.test(r[1])).map(r => r[5]), ['0', '0']);
	const noChannel = { ...unrelated, clients: [{ ...legacy.clients[0], channel: null }] };
	assert.equal(merge({ aps: [noChannel] }).aps[0].clients[0].band, null);

	// Disabled radios and disabled SSIDs never steal clients from an active radio.
	const withOff = { id: '36', mac: '02:00:00:00:00:36', name: 'Den', source: 'native', online: true, ports: [],
		radios: [
			{ name: 'radio0', band: '5g', channel: 36, disabled: true, ssids: [{ ssid: 'Home', disabled: false }] },
			{ name: 'radio1', band: '5g', channel: 44, disabled: false, ssids: [{ ssid: 'Home', disabled: true }] },
			{ name: 'radio2', band: '5g', channel: 149, disabled: false, ssids: [{ ssid: 'Home', disabled: false }] } ],
		clients: [ { mac: '02:00:00:00:00:07', name: 'TV', ssid: 'Home', channel: 149, band: '5g', signal: -55 } ] };
	v.snap = { ...merge({ aps: [withOff] }), radios: [] };
	const offRows = [];
	collect(v.apOverview(v.inventory()[1]), offRows);
	assert.deepEqual(offRows.filter(r => /^radio/.test(r[1])).map(r => r[5]), ['0', '0', '1']);

	// A configured channel is kept, and older reports have no hardware.
	const fixed = { ...ap('40', 'Attic'), radios: [radio('radio0', '2g', 11), radio('radio1', '5g', null)], hardware: undefined };
	assert.deepEqual(merge({ aps: [fixed] }).aps[0].radios.map(r => r.channel), [11, null]);
});

test('identically named AP port cannot expose router stats or settings', () => {
	const v = page('ports');
	v.scope = 'a:1';
	v.scopePorts();
	assert.equal(v.selector.children[1].children[0], 'Office (1)');
	assert.equal(v.rate(v.ports[0], 0), null);
	v.open('lan1');
	assert.equal(v.location.hash, '#ap=a%3A1&port=lan1');
	assert.deepEqual(v.panel.tabs.map(t => t.id), ['overview']);
	assert.match(JSON.stringify(v.panel.tabs[0].render()), /Received.*14/);
	delete v.snap.aps[0].ports;
	v.scopePorts();
	assert.match(JSON.stringify(v.notice), /admin\/settings\/accesspoints/);
	v.snap.aps = [];
	v.scopePorts();
	v.open('lan1', true);
	assert.deepEqual(v.panel.tabs, []);
	v.scope = null;
	v.scopePorts();
	v.open('lan1');
	assert.equal(v.panel.tabs[0].id, 'settings');
});

test('gateway row handles a release without a distribution', () => {
	const v = page('devices');
	v.snap = { aps: [], radios: [], clients: [], devices: {}, board: { hostname: 'router', release: { version: '25.12.6' } }, info: {}, lan: null };
	v.stale = false;
	const row = v.row();
	assert.equal(row.app, 'OpenWrt 25.12.6');
	assert.equal(row.app.includes('undefined'), false);
});
