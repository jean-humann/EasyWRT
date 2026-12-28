const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const source = fs.readFileSync(require.resolve('../overlay/www/luci-static/resources/view/cortex/set/networks.js'), 'utf8');
const ip2n = (ip) => ip.split('.').reduce((n, x) => n * 256 + +x, 0);
const netOf = (ip, bits) => (ip2n(ip) & (bits ? (0xffffffff << (32 - bits)) >>> 0 : 0)) >>> 0;

function makeView(configured, wans) {
	const env = {
		view: { extend: (x) => x }, dom: {}, uci: { sections: () => configured.map((name) => ({ '.name': name })) },
		vlan: {}, vui: {}, cui: {}, E: () => null, L: {},
		_: (s) => s,
		set: { wans: () => wans.map((name) => ({ '.name': name })) },
		data: { netOf, netLabel: (n) => n.toUpperCase() }
	};
	String.prototype.format = function (...a) { return this.replace(/%s/g, () => a.shift()); };
	return Function(...Object.keys(env), source)(...Object.values(env));
}

test('a local network may not overlap the Internet connection subnet', () => {
	const v = makeView([ 'wan', 'lan' ], [ 'wan' ]);
	v.live = {
		wan: { interface: 'wan', 'ipv4-address': [ { address: '10.1.1.129', mask: 24 } ] },
		wan_6: { interface: 'wan_6', 'ipv4-address': [] },
		lan: { interface: 'lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] }
	};
	assert.match(v.vUplinkClash('10.1.1.1/24'), /overlaps the Internet connection WAN \(10\.1\.1\.129\/24\)/);
	assert.match(v.vUplinkClash('10.1.0.1/16'), /overlaps/);
	assert.match(v.vUplinkClash('10.1.1.200/30'), /overlaps/);
	assert.equal(v.vUplinkClash('192.168.1.1/24'), null);
	assert.equal(v.vUplinkClash('10.1.2.1/24'), null);
	assert.equal(v.vUplinkClash('not a cidr'), null);
});

test('configured local network named wan_6 is not treated as a WAN companion', () => {
	const v = makeView([ 'wan', 'lan', 'wan_6' ], [ 'wan' ]);
	v.live = {
		wan: { interface: 'wan', 'ipv4-address': [ { address: '10.1.1.129', mask: 24 } ] },
		wan_6: { interface: 'wan_6', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] }
	};
	assert.equal(v.vUplinkClash('192.168.1.1/24'), null);
});

test('configured WAN named backup_6 is still checked for subnet overlap', () => {
	const v = makeView([ 'wan', 'lan', 'backup_6' ], [ 'wan', 'backup_6' ]);
	v.live = {
		wan: { interface: 'wan', 'ipv4-address': [ { address: '10.1.1.129', mask: 24 } ] },
		backup_6: { interface: 'backup_6', 'ipv4-address': [ { address: '172.16.0.1', mask: 24 } ] }
	};
	assert.match(v.vUplinkClash('172.16.0.1/24'), /overlaps the Internet connection BACKUP_6/);
});

test('an unconfigured dynamic _6 companion of a WAN is still checked', () => {
	const v = makeView([ 'wan', 'lan' ], [ 'wan' ]);
	v.live = {
		wan: { interface: 'wan', 'ipv4-address': [ { address: '10.2.0.1', mask: 24 } ] },
		wan_6: { interface: 'wan_6', 'ipv4-address': [ { address: '10.1.1.130', mask: 24 } ] }
	};
	assert.match(v.vUplinkClash('10.1.1.1/24'), /overlaps the Internet connection WAN_6/);
});
