"""Unit and integration tests for optional add-on easywrt-addon-members."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'overlay'
CORTEX = OVERLAY / 'usr/share/ucode/cortex'
HELPER = CORTEX / 'members.uc'
TIMELINE = CORTEX / 'timeline.uc'
CLI = OVERLAY / 'usr/sbin/easywrt-members'
INIT = OVERLAY / 'etc/init.d/easywrt-members'
CONFIG = OVERLAY / 'etc/config/easywrt-members'
NFT = OVERLAY / 'usr/share/nftables.d/table-post/20-easywrt-members.nft'
RPCD = OVERLAY / 'usr/share/rpcd/ucode/easywrt-members.uc'
ACL = OVERLAY / 'usr/share/rpcd/acl.d/easywrt-members.json'
JS = OVERLAY / 'www/luci-static/resources/cortex/members.js'
HOOK = ROOT / 'packaging/pilot/members-hook.sh'


def discover_ucode_builds():
    builds = []
    seen = set()
    for candidate in sorted(ROOT.glob('.work/ctest*/ucode')):
        if candidate.is_file() and (candidate.parent / 'fs.so').exists():
            resolved = str(candidate)
            if resolved not in seen:
                seen.add(resolved)
                builds.append(candidate)
    extra = os.environ.get('UCODE_BIN') or shutil.which('ucode')
    if extra:
        p = Path(extra)
        if p.is_file() and (p.parent / 'fs.so').exists() and str(p) not in seen:
            builds.append(p)
    return builds


BUILDS = discover_ucode_builds()

# Multi-config fake UCI module supporting options and array lists.
FAKE_UCI = r'''
import * as fs from 'fs';

function cfgdir() { return getenv('MEMBERS_UCI_DIR'); }
function cfgpath(conf) { return cfgdir() + '/' + conf; }

function parse(conf) {
	const text = fs.readfile(cfgpath(conf));
	if (text == null) return null;
	const sections = [];
	let cur = null;
	for (let raw in split(text, '\n')) {
		const line = trim(raw);
		if (line == '' || substr(line, 0, 1) == '#') continue;
		let m = match(line, /^config[ \t]+([a-zA-Z0-9_-]+)([ \t]+'([^']*)'|[ \t]+"([^"]*)")?/);
		if (m) {
			cur = { type: m[1], name: m[3] ?? m[4] ?? null, items: [] };
			push(sections, cur);
			continue;
		}
		m = match(line, /^(option|list)[ \t]+([a-zA-Z0-9_]+)[ \t]+('([^']*)'|"([^"]*)"|([^ \t]+))/);
		if (m && cur)
			push(cur.items, { kind: m[1], key: m[2], val: m[4] ?? m[5] ?? m[6] ?? '' });
	}
	return sections;
}

function find(sections, name) {
	for (let s in sections)
		if (s.name == name) return s;
	return null;
}

function write(conf, sections) {
	let out = '';
	for (let s in sections) {
		out += 'config ' + s.type + " '" + s.name + "'\n";
		for (let it in s.items)
			out += '\t' + it.kind + ' ' + it.key + " '" + it.val + "'\n";
		out += '\n';
	}
	return fs.writefile(cfgpath(conf), out);
}

function to_obj(s) {
	const out = { '.type': s.type, '.name': s.name };
	for (let it in s.items) {
		if (it.kind == 'list') {
			if (type(out[it.key]) != 'array') out[it.key] = [];
			push(out[it.key], it.val);
		} else {
			out[it.key] = it.val;
		}
	}
	return out;
}

export function cursor() {
	const pending = {};
	function load(conf) {
		if (!(conf in pending))
			pending[conf] = parse(conf) ?? [];
		return pending[conf];
	}
	return {
		foreach: function(conf, stype, cb) {
			const ss = load(conf);
			for (let s in ss)
				if (!stype || s.type == stype) cb(to_obj(s));
		},
		get_all: function(conf, section) {
			const s = find(load(conf), section);
			return s ? to_obj(s) : null;
		},
		get: function(conf, section, option) {
			const s = find(load(conf), section);
			if (!s) return null;
			if (option == null) return s.type;
			for (let it in s.items)
				if (it.key == option) return it.val;
			return null;
		},
		set: function(conf, section, key, value) {
			const ss = load(conf);
			let s = find(ss, section);
			if (value == null) {
				if (!s) { s = { type: key, name: section, items: [] }; push(ss, s); }
				else s.type = key;
				return true;
			}
			if (!s) { s = { type: section, name: section, items: [] }; push(ss, s); }
			s.items = filter(s.items, (it) => it.key != key);
			if (type(value) == 'array') {
				for (let v in value)
					push(s.items, { kind: 'list', key: key, val: '' + v });
			} else {
				push(s.items, { kind: 'option', key: key, val: '' + value });
			}
			return true;
		},
		delete: function(conf, section, option) {
			const ss = load(conf);
			if (option != null) {
				const s = find(ss, section);
				if (s) s.items = filter(s.items, (it) => it.key != option);
				return true;
			}
			pending[conf] = filter(ss, (s) => s.name != section);
			return true;
		},
		commit: function(conf) {
			return write(conf, load(conf)) != null;
		}
	};
};
'''


def run_ucode_expr(exe, code, extra_lib=None, env=None):
    cmd = [str(exe), '-L', f'{exe.parent}/*.so']
    if extra_lib:
        cmd += ['-L', f'{extra_lib}/*.uc']
    cmd += ['-L', f'{OVERLAY / "usr/share/ucode"}/*.uc', '-e', code]
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(cmd, capture_output=True, text=True, env=run_env)


def run_ucode_script(exe, script_path, args=None, extra_lib=None, env=None):
    cmd = [str(exe), '-L', f'{exe.parent}/*.so']
    if extra_lib:
        cmd += ['-L', f'{extra_lib}/*.uc']
    cmd += ['-L', f'{OVERLAY / "usr/share/ucode"}/*.uc', '--', str(script_path)]
    if args:
        cmd += list(args)
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(cmd, capture_output=True, text=True, env=run_env)


class MembersStaticContractTest(unittest.TestCase):
    def test_files_permissions_and_shell_syntax(self):
        for p in (HELPER, CLI, INIT, CONFIG, NFT, RPCD, ACL, JS, HOOK):
            self.assertTrue(p.is_file(), f'Missing {p}')
        for p in (CLI, INIT, HOOK):
            self.assertTrue(os.access(p, os.X_OK), f'Expected executable bit on {p}')
        for sh_script in (INIT, HOOK):
            res = subprocess.run(['sh', '-n', str(sh_script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'{sh_script}: {res.stderr}')

    def test_openwrt_24105_export_function_semicolons(self):
        src = HELPER.read_text()
        exports = list(re.finditer(r'^export function\s+\w+\s*\(', src, re.M))
        self.assertGreaterEqual(len(exports), 15)
        for m in exports:
            tail = src[m.start():]
            close = re.search(r'^\}(.?)$', tail, re.M)
            self.assertIsNotNone(close, f'No closing brace for {m.group(0)}')
            self.assertEqual(close.group(1), ';',
                             f'Missing semicolon after closing brace for {m.group(0)}')

    def test_acl_least_privilege(self):
        doc = json.loads(ACL.read_text())
        self.assertEqual(list(doc.keys()), ['easywrt-members'])
        entry = doc['easywrt-members']
        self.assertEqual(entry['read'], {'ubus': {'easywrt.members': ['list', 'status']}})
        self.assertEqual(entry['write'], {'ubus': {'easywrt.members': ['save', 'delete', 'pause', 'resume', 'apply']}})
        self.assertNotIn('file', entry.get('read', {}))
        self.assertNotIn('file', entry.get('write', {}))
        self.assertNotIn('uci', entry.get('read', {}))
        self.assertNotIn('uci', entry.get('write', {}))

    def test_nftables_and_init_contract(self):
        nft_text = NFT.read_text()
        self.assertIn('set paused_macs', nft_text)
        self.assertIn('type ether_addr', nft_text)
        self.assertIn('hook forward', nft_text)
        self.assertIn('ether saddr @paused_macs drop', nft_text)
        self.assertNotIn('hook input', nft_text)
        self.assertNotIn('hook output', nft_text)

        init_text = INIT.read_text()
        self.assertIn('USE_PROCD=1', init_text)
        self.assertIn('CLI=/usr/sbin/easywrt-members', init_text)
        self.assertIn('procd_add_reload_trigger "firewall"', init_text)
        self.assertIn('sync', init_text)
        self.assertIn('apply --boot', init_text)


@unittest.skipUnless(BUILDS, 'ucode runtime with fs.so not found')
class MembersLibraryTest(unittest.TestCase):
    def test_validation_and_private_mac(self):
        code = r'''
import * as m from 'cortex.members';
const out = {
	norm_ok: m.normalize_mac('aa:bb:cc:dd:ee:ff'),
	norm_ws: m.normalize_mac(' 00:11:22:33:44:55 '),
	norm_bcast: m.normalize_mac('ff:ff:ff:ff:ff:ff'),
	norm_zero: m.normalize_mac('00:00:00:00:00:00'),
	norm_mcast: m.normalize_mac('01:11:22:33:44:55'),
	norm_nl: m.normalize_mac("00:11:22:33:44:55\n"),
	priv_laa: m.is_private_mac('02:11:22:33:44:55'),
	priv_laa2: m.is_private_mac('de:ad:be:ef:00:01'),
	priv_global: m.is_private_mac('00:11:22:33:44:55'),
	priv_mcast: m.is_private_mac('03:11:22:33:44:55'),
	name_ok: m.valid_name('Alice'),
	name_empty: m.valid_name('   '),
	name_nl: m.valid_name("Alice\nBob"),
	name_ctrl: m.valid_name("Alice\x07"),
	name_long: m.valid_name('a123456789b123456789c123456789d123456789e123456789'),
	sched_same: m.check_schedule({ member: 'm1', enabled: true, days: [0], pause_start: '21:00', pause_end: '21:00' }).error,
	sched_empty_days: m.check_schedule({ member: 'm1', enabled: true, days: [], pause_start: '21:00', pause_end: '07:00' }).error,
	sched_bad_label: m.check_schedule({ member: 'm1', enabled: true, label: "Bed\ntime", days: [1], pause_start: '21:00', pause_end: '07:00' }).error,
	sched_ok: m.check_schedule({ member: 'm1', enabled: true, label: 'Bedtime', days: [5, 0, 5], pause_start: '21:00', pause_end: '07:00' }),
};
print(sprintf('%J', out));
'''
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)):
                res = run_ucode_expr(exe, code)
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout)
                self.assertEqual(out['norm_ok'], 'AA:BB:CC:DD:EE:FF')
                self.assertEqual(out['norm_ws'], '00:11:22:33:44:55')
                self.assertIsNone(out['norm_bcast'])
                self.assertIsNone(out['norm_zero'])
                self.assertIsNone(out['norm_mcast'])
                self.assertIsNone(out['norm_nl'])
                self.assertTrue(out['priv_laa'])
                self.assertTrue(out['priv_laa2'])
                self.assertFalse(out['priv_global'])
                self.assertFalse(out['priv_mcast'])
                self.assertTrue(out['name_ok'])
                self.assertFalse(out['name_empty'])
                self.assertFalse(out['name_nl'])
                self.assertFalse(out['name_ctrl'])
                self.assertFalse(out['name_long'])
                self.assertEqual(out['sched_same'], 'pause_end')
                self.assertEqual(out['sched_empty_days'], 'days')
                self.assertEqual(out['sched_bad_label'], 'label')
                self.assertEqual(out['sched_ok']['days'], [0, 5])

    def test_schedule_sunday_wday7_overnight_and_unset_clock(self):
        code = r'''
import * as m from 'cortex.members';
// 1704621600 = 2024-01-07 10:00:00 UTC (Sunday; localtime wday == 7)
const sun_1000 = 1704621600;
const sun_2130 = 1704663000;
const mon_0200 = 1704679200;
const mon_0700 = 1704697200;
const sat_2300 = 1704582000;
const sun_0200 = 1704592800;

const s_day = { member: 'kid', enabled: true, days: [0], pause_start: '09:00', pause_end: '17:00' };
const s_night_sun = { member: 'kid', enabled: true, days: [0], pause_start: '21:00', pause_end: '07:00' };
const s_night_sat = { member: 'kid', enabled: true, days: [6], pause_start: '21:00', pause_end: '07:00' };

const member = {
	id: 'kid', name: 'Kid', kind: 'child',
	macs: ['00:11:22:33:44:01'],
	paused: false, pause_until: 0
};
const manual_member = {
	id: 'kid2', name: 'Kid2', kind: 'child',
	macs: ['00:11:22:33:44:02'],
	paused: true, pause_until: 0
};
const timed_member = {
	id: 'kid3', name: 'Kid3', kind: 'child',
	macs: ['00:11:22:33:44:03'],
	paused: true, pause_until: sun_1000 + 600
};

print(sprintf('%J', {
	sun_day_active: m.is_schedule_active(s_day, localtime(sun_1000)),
	sun_night_start: m.is_schedule_active(s_night_sun, localtime(sun_2130)),
	sun_night_wrap_mon: m.is_schedule_active(s_night_sun, localtime(mon_0200)),
	sun_night_end_mon: m.is_schedule_active(s_night_sun, localtime(mon_0700)),
	sun_night_not_sun_early: m.is_schedule_active(s_night_sun, localtime(sun_0200)),
	sat_night_wrap_sun: m.is_schedule_active(s_night_sat, localtime(sun_0200)),
	sat_night_active: m.is_schedule_active(s_night_sat, localtime(sat_2300)),
	clock_bad: m.clock_valid(100000),
	clock_ok: m.clock_valid(1700000000),
	unset_clock_sched: m.member_state(member, [s_night_sun], 100000),
	unset_clock_manual: m.member_state(manual_member, [], 100000),
	valid_clock_sched: m.member_state(member, [s_night_sun], mon_0200),
	timed_active: m.member_state(timed_member, [], sun_1000 + 60),
	timed_expired: m.member_state(timed_member, [], sun_1000 + 600),
}));
'''
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)):
                res = run_ucode_expr(exe, code, env={'TZ': 'UTC'})
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout)
                self.assertTrue(out['sun_day_active'])
                self.assertTrue(out['sun_night_start'])
                self.assertTrue(out['sun_night_wrap_mon'])
                self.assertFalse(out['sun_night_end_mon'])
                self.assertFalse(out['sun_night_not_sun_early'])
                self.assertTrue(out['sat_night_wrap_sun'])
                self.assertTrue(out['sat_night_active'])
                self.assertFalse(out['clock_bad'])
                self.assertTrue(out['clock_ok'])
                self.assertFalse(out['unset_clock_sched']['paused'])
                self.assertTrue(out['unset_clock_manual']['paused'])
                self.assertEqual(out['unset_clock_manual']['reason'], 'manual')
                self.assertTrue(out['valid_clock_sched']['paused'])
                self.assertEqual(out['valid_clock_sched']['reason'], 'schedule')
                self.assertTrue(out['timed_active']['paused'])
                self.assertEqual(out['timed_active']['reason'], 'timed')
                self.assertFalse(out['timed_expired']['paused'])
                self.assertTrue(out['timed_expired']['timed_expired'])

    def test_event_driven_cron_generation_and_merge(self):
        code = r'''
import * as m from 'cortex.members';
const members = [
	{
		id: 'alice', name: 'Alice', kind: 'child',
		macs: ['00:11:22:33:44:01'],
		paused: true, pause_until: 1704625200
	}
];
const schedules = [
	{ member: 'alice', enabled: true, days: [0, 1, 2, 3, 4], pause_start: '21:00', pause_end: '07:00' },
	{ member: 'alice', enabled: false, days: [5], pause_start: '15:00', pause_end: '16:00' }
];
const lines = m.cron_lines(members, schedules, 1704621600);
const merged = m.crontab_merge("0 3 * * * /usr/sbin/other\n1 1 * * * /old # easywrt-members\n", lines);
const cleaned = m.crontab_merge(merged, []);
print(sprintf('%J', { lines, merged, cleaned }));
'''
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)):
                res = run_ucode_expr(exe, code, env={'TZ': 'UTC'})
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout)
                self.assertEqual(len(out['lines']), 3)
                for line in out['lines']:
                    self.assertNotIn('* * * * *', line)
                    self.assertIn('# easywrt-members', line)
                self.assertTrue(any(l.startswith('0 21 * * 0,1,2,3,4 ') for l in out['lines']))
                self.assertTrue(any(l.startswith('0 7 * * 1,2,3,4,5 ') for l in out['lines']))
                self.assertTrue(any(l.startswith('0 11 7 1 * ') for l in out['lines']))
                self.assertIn('/usr/sbin/other', out['merged'])
                self.assertNotIn('/old # easywrt-members', out['merged'])
                self.assertEqual(out['cleaned'], '0 3 * * * /usr/sbin/other\n')

    def test_anti_lockout_arp_only_and_conntrack_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sys_net = base / 'sys_net'
            (sys_net / 'br-lan').mkdir(parents=True)
            (sys_net / 'br-lan/address').write_text('00:aa:bb:cc:dd:01\n')
            (sys_net / 'lo').mkdir(parents=True)
            (sys_net / 'lo/address').write_text('00:00:00:00:00:00\n')

            aps_dir = base / 'aps_dir'
            (aps_dir / '00aabbccdd02').mkdir(parents=True)
            (aps_dir / '00aabbccdd02/enabled').write_text('1\n')
            aps_cache = base / 'aps_cache'
            aps_cache.mkdir()
            (aps_cache / '00aabbccdd02.json').write_text(json.dumps({
                'mac': '00:AA:BB:CC:DD:02',
                'mesh_macs': ['00:AA:BB:CC:DD:22'],
                'ports': [{'mac': '00:AA:BB:CC:DD:23'}]
            }))

            arp = base / 'arp'
            arp.write_text(
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                "192.168.1.50     0x1         0x2         00:aa:bb:cc:dd:03     *        br-lan\n"
                "192.168.1.51     0x1         0x0         00:aa:bb:cc:dd:04     *        br-lan\n"
            )

            flush_file = base / 'nf_conntrack_flush'
            flush_file.write_text('')

            code = f'''
import * as m from 'cortex.members';
const rmacs = m.router_macs({json.dumps(str(sys_net))});
const apmacs = m.enrolled_ap_macs({json.dumps(str(aps_dir))}, {json.dumps(str(aps_cache))});
const caller_ok = m.arp_mac_for_ip('192.168.1.50', {json.dumps(str(arp))});
const caller_incomplete = m.arp_mac_for_ip('192.168.1.51', {json.dumps(str(arp))});
const caller_missing = m.arp_mac_for_ip('192.168.1.99', {json.dumps(str(arp))});
const opts = {{ sys_net_dir: {json.dumps(str(sys_net))}, aps_dir: {json.dumps(str(aps_dir))}, aps_cache_dir: {json.dumps(str(aps_cache))}, arp_path: {json.dumps(str(arp))}, caller_ip: '192.168.1.50' }};
const chk_router = m.check_protected_macs(['00:AA:BB:CC:DD:01'], opts);
const chk_ap = m.check_protected_macs(['00:AA:BB:CC:DD:02'], opts);
const chk_ap_mesh = m.check_protected_macs(['00:AA:BB:CC:DD:22'], opts);
const chk_sess = m.check_protected_macs(['00:AA:BB:CC:DD:03'], opts);
const chk_client = m.check_protected_macs(['00:11:22:33:44:55'], opts);

const neigh_text = "192.168.1.70 dev br-lan lladdr 00:11:22:33:44:55 REACHABLE\\n"
	+ "fe80::1%br-lan dev br-lan lladdr 00:11:22:33:44:55 STALE\\n"
	+ "2001:db8::5 dev br-lan lladdr 00:11:22:33:44:55 REACHABLE\\n"
	+ "192.168.1.80 dev br-lan lladdr 00:11:22:33:44:66 REACHABLE\\n";
const parsed_ips = m.parse_ip_neigh(neigh_text, ['00:11:22:33:44:55']);
const flush_res = m.flush_conntrack_ips(['192.168.1.70', '', '192.168.1.1\\n192.168.1.2', 'fe80::1%br-lan', 'not-an-ip', '2001:db8::5'], {json.dumps(str(flush_file))});
const nft_empty = m.nft_sync_script([], false);
const nft_some = m.nft_sync_script(['00:11:22:33:44:55'], true);
print(sprintf('%J', {{
	rmacs, apmacs, caller_ok, caller_incomplete, caller_missing,
	chk_router, chk_ap, chk_ap_mesh, chk_sess, chk_client,
	parsed_ips, flush_res, nft_empty, nft_some
}}));
'''
            for exe in BUILDS:
                with self.subTest(ucode=str(exe)):
                    res = run_ucode_expr(exe, code)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    out = json.loads(res.stdout)
                    self.assertEqual(out['rmacs'], ['00:AA:BB:CC:DD:01'])
                    self.assertEqual(out['apmacs'], ['00:AA:BB:CC:DD:02', '00:AA:BB:CC:DD:22', '00:AA:BB:CC:DD:23'])
                    self.assertEqual(out['caller_ok'], '00:AA:BB:CC:DD:03')
                    self.assertIsNone(out['caller_incomplete'])
                    self.assertIsNone(out['caller_missing'])
                    self.assertTrue(out['chk_router']['protected'])
                    self.assertEqual(out['chk_router']['kind'], 'router')
                    self.assertTrue(out['chk_ap']['protected'])
                    self.assertEqual(out['chk_ap']['kind'], 'ap')
                    self.assertTrue(out['chk_ap_mesh']['protected'])
                    self.assertEqual(out['chk_ap_mesh']['kind'], 'ap')
                    self.assertTrue(out['chk_sess']['protected'])
                    self.assertEqual(out['chk_sess']['kind'], 'caller')
                    self.assertFalse(out['chk_client']['protected'])
                    self.assertEqual(out['parsed_ips'], ['192.168.1.70', '2001:db8::5'])
                    self.assertEqual(out['flush_res']['flushed'], ['192.168.1.70', '2001:db8::5'])
                    self.assertEqual(len(out['flush_res']['skipped']), 4)
                    self.assertIn('flush set inet fw4 paused_macs', out['nft_empty'])
                    self.assertNotIn('add element', out['nft_empty'])
                    self.assertIn('set paused_macs {', out['nft_some'])
                    self.assertIn('00:11:22:33:44:55', out['nft_some'])

    def test_timeline_parses_members_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = r'''
import * as fs from 'fs';
import * as m from 'cortex.members';
const l1 = m.format_log_event('paused', 'manual', 'alice', "Alice\nSmith");
const l2 = m.format_log_event('paused', 'timed', 'alice', 'Alice', 1704625200);
const l3 = m.format_log_event('resumed', 'expired', 'alice', 'Alice');
const l4 = m.format_log_event('paused', 'schedule', 'bob', 'Bob');
const src = fs.readfile(getenv('TIMELINE_SRC'));
const mod_path = getenv('TMP_DIR') + '/tl_test.uc';
fs.writefile(mod_path, src + "\nexport function _parse(line) { return parse(line); };\n");
print(sprintf('%J', { l1, l2, l3, l4 }));
'''
            for exe in BUILDS:
                with self.subTest(ucode=str(exe)):
                    res = run_ucode_expr(exe, code, env={
                        'TIMELINE_SRC': str(TIMELINE),
                        'TMP_DIR': tmp,
                        'TZ': 'UTC'
                    })
                    self.assertEqual(res.returncode, 0, res.stderr)
                    lines = json.loads(res.stdout)
                    self.assertEqual(lines['l1'], 'paused manual member=alice name=Alice Smith')
                    self.assertEqual(lines['l2'], 'paused timed member=alice until=1704625200 name=Alice')

                    parse_code = f'''
import * as tl from 'tl_test';
const e1 = tl._parse('Sun Jan  7 10:00:00 2024 user.notice easywrt-members: {lines["l1"]}');
const e2 = tl._parse('Sun Jan  7 10:01:00 2024 user.notice easywrt-members: {lines["l2"]}');
const e3 = tl._parse('Sun Jan  7 11:00:00 2024 user.notice easywrt-members: {lines["l3"]}');
const e4 = tl._parse('Sun Jan  7 21:00:00 2024 user.notice easywrt-members: {lines["l4"]}');
print(sprintf('%J', [e1, e2, e3, e4]));
'''
                    res2 = run_ucode_expr(exe, parse_code, extra_lib=tmp, env={'TZ': 'UTC'})
                    self.assertEqual(res2.returncode, 0, res2.stderr)
                    events = json.loads(res2.stdout)
                    self.assertEqual(events[0]['source'], 'members')
                    self.assertEqual(events[0]['device'], 'Alice Smith')
                    self.assertEqual(events[0]['action'], 'Internet paused')
                    self.assertEqual(events[0]['detail'], 'Manual pause')
                    self.assertEqual(events[1]['action'], 'Internet paused')
                    self.assertEqual(events[1]['detail'], 'Timed until 11:00')
                    self.assertEqual(events[2]['action'], 'Internet resumed')
                    self.assertEqual(events[2]['detail'], 'Timed pause ended')
                    self.assertEqual(events[3]['action'], 'Internet paused')
                    self.assertEqual(events[3]['detail'], 'Scheduled pause')


@unittest.skipUnless(BUILDS, 'ucode runtime with fs.so not found')
class MembersCliAndRpcdTest(unittest.TestCase):
    def _make_harness(self, base: Path):
        uci_dir = base / 'uci'
        uci_dir.mkdir(exist_ok=True)
        (uci_dir / 'easywrt-members').write_text('')

        lib_dir = base / 'lib'
        lib_dir.mkdir(exist_ok=True)
        (lib_dir / 'uci.uc').write_text(FAKE_UCI)

        sys_net = base / 'sys_net'
        (sys_net / 'br-lan').mkdir(parents=True, exist_ok=True)
        (sys_net / 'br-lan/address').write_text('00:aa:bb:cc:dd:01\n')

        aps_dir = base / 'aps_dir'
        (aps_dir / '00aabbccdd02').mkdir(parents=True, exist_ok=True)
        (aps_dir / '00aabbccdd02/enabled').write_text('1\n')
        aps_cache = base / 'aps_cache'
        aps_cache.mkdir(exist_ok=True)

        arp = base / 'arp'
        arp.write_text(
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.50     0x1         0x2         00:aa:bb:cc:dd:03     *        br-lan\n"
        )

        state_dir = base / 'state'
        state_dir.mkdir(exist_ok=True)
        crontab = base / 'crontab'
        crontab.write_text("0 3 * * * /usr/sbin/unrelated\n")
        lockdir = base / 'cron.lock'
        lock_path = base / 'members.lock'
        flush_file = base / 'nf_conntrack_flush'
        flush_file.write_text('')
        nft_log = base / 'nft.log'
        logger_log = base / 'logger.log'

        fake_bin = base / 'bin'
        fake_bin.mkdir(exist_ok=True)

        fake_nft = fake_bin / 'nft'
        fake_nft.write_text(
            '#!/bin/sh\n'
            'if [ "$1" = "list" ]; then exit 0; fi\n'
            'if [ "$1" = "-f" ] && [ "$2" = "-" ]; then\n'
            '  echo "---NFT---" >> "$FAKE_NFT_LOG"\n'
            '  cat >> "$FAKE_NFT_LOG"\n'
            '  exit 0\n'
            'fi\n'
            'exit 0\n'
        )
        fake_nft.chmod(0o755)

        fake_ip = fake_bin / 'ip'
        fake_ip.write_text(
            '#!/bin/sh\n'
            'echo "192.168.1.70 dev br-lan lladdr 00:11:22:33:44:01 REACHABLE"\n'
            'echo "192.168.1.71 dev br-lan lladdr 00:11:22:33:44:02 REACHABLE"\n'
        )
        fake_ip.chmod(0o755)

        fake_logger = fake_bin / 'logger'
        fake_logger.write_text(
            '#!/bin/sh\n'
            'echo "$*" >> "$FAKE_LOGGER_LOG"\n'
        )
        fake_logger.chmod(0o755)

        fake_cron = fake_bin / 'cron'
        fake_cron.write_text('#!/bin/sh\nexit 0\n')
        fake_cron.chmod(0o755)

        fake_install = fake_bin / 'install-cron'
        fake_install.write_text(f'#!/bin/sh\ncat > "{crontab}"\n')
        fake_install.chmod(0o755)

        return {
            'uci_dir': uci_dir,
            'lib_dir': lib_dir,
            'sys_net': sys_net,
            'aps_dir': aps_dir,
            'aps_cache': aps_cache,
            'arp': arp,
            'state_dir': state_dir,
            'crontab': crontab,
            'lockdir': lockdir,
            'lock_path': lock_path,
            'flush_file': flush_file,
            'nft_log': nft_log,
            'logger_log': logger_log,
            'fake_nft': fake_nft,
            'fake_ip': fake_ip,
            'fake_logger': fake_logger,
            'fake_cron': fake_cron,
            'fake_install': fake_install,
        }

    def _cli_args(self, h, subcmd, extra=None):
        args = [
            subcmd,
            '--nft-bin', str(h['fake_nft']),
            '--ip-bin', str(h['fake_ip']),
            '--logger-bin', str(h['fake_logger']),
            '--conntrack', str(h['flush_file']),
            '--state-dir', str(h['state_dir']),
            '--crontab', str(h['crontab']),
            '--install', str(h['fake_install']),
            '--lockdir', str(h['lockdir']),
            '--sys-net', str(h['sys_net']),
            '--aps-dir', str(h['aps_dir']),
            '--aps-cache', str(h['aps_cache']),
            '--lock-path', str(h['lock_path']),
            '--no-cron-init',
        ]
        if extra:
            args += list(extra)
        return args

    def test_rpcd_crud_reassignment_pause_resume_and_antilockout(self):
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                h = self._make_harness(base)

                cli_wrap = base / 'cli-wrap.sh'
                cli_wrap.write_text(
                    '#!/bin/sh\n'
                    f'exec "{exe}" -L "{exe.parent}/*.so" -L "{h["lib_dir"]}/*.uc" '
                    f'-L "{OVERLAY / "usr/share/ucode"}/*.uc" -- "{CLI}" "$@" '
                    f'--nft-bin "{h["fake_nft"]}" --ip-bin "{h["fake_ip"]}" '
                    f'--logger-bin "{h["fake_logger"]}" --conntrack "{h["flush_file"]}" '
                    f'--state-dir "{h["state_dir"]}" --crontab "{h["crontab"]}" --install "{h["fake_install"]}" '
                    f'--lockdir "{h["lockdir"]}" --sys-net "{h["sys_net"]}" '
                    f'--aps-dir "{h["aps_dir"]}" --aps-cache "{h["aps_cache"]}" '
                    f'--lock-path "{h["lock_path"]}" --time 1704621600 --no-cron-init\n'
                )
                cli_wrap.chmod(0o755)

                rpcd_copy = base / 'rpcd.uc'
                rpcd_src = RPCD.read_text()
                for old, new in [
                    ("'/etc/config/easywrt-members'", repr(str(h['uci_dir'] / 'easywrt-members'))),
                    ("'/usr/sbin/easywrt-members'", repr(str(cli_wrap))),
                    ("'/etc/init.d/cron'", repr(str(h['fake_cron']))),
                    ('const CRONTAB = mem.CRONTAB;', f'const CRONTAB = {str(h["crontab"])!r};'),
                    ("'/usr/bin/logger'", repr(str(h['fake_logger']))),
                    ("'/sys/class/net'", repr(str(h['sys_net']))),
                    ("'/etc/easywrt-aps'", repr(str(h['aps_dir']))),
                    ("'/tmp/easywrt-aps'", repr(str(h['aps_cache']))),
                    ("'/proc/net/arp'", repr(str(h['arp']))),
                    ('mem.acquire_lock()', f'mem.acquire_lock({str(h["lock_path"])!r})'),
                ]:
                    self.assertIn(old, rpcd_src)
                    rpcd_src = rpcd_src.replace(old, new)
                rpcd_copy.write_text(rpcd_src)

                env = {
                    'TZ': 'UTC',
                    'MEMBERS_UCI_DIR': str(h['uci_dir']),
                    'MEMBERS_TEST_TIME': '1704621600',
                    'FAKE_NFT_LOG': str(h['nft_log']),
                    'FAKE_LOGGER_LOG': str(h['logger_log']),
                }

                driver = base / 'run_rpcd.uc'
                driver.write_text(f'''
const obj = loadfile({json.dumps(str(rpcd_copy))})();
const api = obj['easywrt.members'];
function call(method, args) {{
	return api[method].call({{ args: args ?? {{}} }});
}}

const out = {{}};
out.create_alice = call('save', {{
	name: 'Alice', kind: 'child',
	macs: ['00:11:22:33:44:01'],
	schedules: [{{ enabled: true, label: 'Bedtime', days: [0, 1, 2, 3, 4], pause_start: '21:00', pause_end: '07:00' }}]
}});

out.create_bob = call('save', {{
	name: 'Bob', kind: 'adult',
	macs: ['00:11:22:33:44:01', '00:11:22:33:44:02']
}});
out.after_reassign = call('list', {{}});

out.pause_bob = call('pause', {{ id: out.create_bob.member.id, caller_ip: '192.168.1.50' }});
out.status_paused = call('status', {{}});

out.save_session_on_paused = call('save', {{
	id: out.create_bob.member.id, name: 'Bob', kind: 'adult',
	macs: ['00:11:22:33:44:01', '00:AA:BB:CC:DD:03'],
	caller_ip: '192.168.1.50'
}});

out.save_router = call('save', {{ name: 'RouterTest', kind: 'adult', macs: ['00:AA:BB:CC:DD:01'] }});
out.pause_router = call('pause', {{ id: out.save_router.member.id, caller_ip: '192.168.1.50' }});

out.save_ap = call('save', {{ name: 'APTest', kind: 'adult', macs: ['00:AA:BB:CC:DD:02'] }});
out.pause_ap = call('pause', {{ id: out.save_ap.member.id, caller_ip: '192.168.1.50' }});

out.save_sess = call('save', {{ name: 'SessTest', kind: 'adult', macs: ['00:AA:BB:CC:DD:03'] }});
out.pause_sess = call('pause', {{ id: out.save_sess.member.id, caller_ip: '192.168.1.50' }});

out.resume_bob = call('resume', {{ id: out.create_bob.member.id }});
out.timed_bob = call('pause', {{ id: out.create_bob.member.id, minutes: 15, caller_ip: '192.168.1.50' }});
out.delete_bob = call('delete', {{ id: out.create_bob.member.id }});
out.final_list = call('list', {{}});

print(sprintf('%J', out));
''')
                res = run_ucode_script(exe, driver, extra_lib=h['lib_dir'], env=env)
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout)

                self.assertTrue(out['create_alice']['ok'], out['create_alice'])
                self.assertTrue(out['create_bob']['ok'], out['create_bob'])

                alice_id = out['create_alice']['member']['id']
                bob_id = out['create_bob']['member']['id']
                by_id = {m['id']: m for m in out['after_reassign']['members']}
                self.assertEqual(by_id[alice_id]['macs'], [])
                self.assertEqual(by_id[bob_id]['macs'],
                                 ['00:11:22:33:44:01', '00:11:22:33:44:02'])

                self.assertTrue(out['pause_bob']['ok'], out['pause_bob'])
                self.assertEqual(out['status_paused']['paused_members'], 1)
                self.assertEqual(out['status_paused']['paused_macs'],
                                 ['00:11:22:33:44:01', '00:11:22:33:44:02'])

                self.assertFalse(out['save_session_on_paused']['ok'])
                self.assertEqual(out['save_session_on_paused']['error'], 'protected_device')
                self.assertEqual(out['save_session_on_paused']['kind'], 'caller')

                self.assertFalse(out['pause_router']['ok'])
                self.assertEqual(out['pause_router']['error'], 'protected_device')
                self.assertEqual(out['pause_router']['kind'], 'router')

                self.assertFalse(out['pause_ap']['ok'])
                self.assertEqual(out['pause_ap']['error'], 'protected_device')
                self.assertEqual(out['pause_ap']['kind'], 'ap')

                self.assertFalse(out['pause_sess']['ok'])
                self.assertEqual(out['pause_sess']['error'], 'protected_device')
                self.assertEqual(out['pause_sess']['kind'], 'caller')

                self.assertTrue(out['resume_bob']['ok'])
                self.assertTrue(out['timed_bob']['ok'])
                self.assertGreater(out['timed_bob']['member']['pause_until'], 0)
                self.assertTrue(out['delete_bob']['ok'])
                self.assertNotIn(bob_id, [m['id'] for m in out['final_list']['members']])

                nft_log = h['nft_log'].read_text()
                self.assertIn('00:11:22:33:44:01', nft_log)
                self.assertIn('00:11:22:33:44:02', nft_log)
                cron_text = h['crontab'].read_text()
                self.assertIn('/usr/sbin/unrelated', cron_text)
                self.assertIn('# easywrt-members', cron_text)
                logger_text = h['logger_log'].read_text()
                self.assertIn('paused manual member=' + bob_id, logger_text)
                self.assertIn('resumed manual member=' + bob_id, logger_text)

    def test_cli_apply_schedule_expiry_and_defense_in_depth(self):
        for exe in BUILDS:
            with self.subTest(ucode=str(exe)), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                h = self._make_harness(base)
                (h['uci_dir'] / 'easywrt-members').write_text(
                    "config member 'kid'\n"
                    "\toption name 'Kid'\n"
                    "\toption kind 'child'\n"
                    "\toption paused '1'\n"
                    "\toption pause_until '1704625200'\n"
                    "\tlist mac '00:11:22:33:44:01'\n"
                    "\tlist mac '00:AA:BB:CC:DD:01'\n\n"
                    "config schedule 'kid_s1'\n"
                    "\toption member 'kid'\n"
                    "\toption enabled '1'\n"
                    "\toption pause_start '21:00'\n"
                    "\toption pause_end '07:00'\n"
                    "\toption days '0'\n"
                )
                env = {
                    'TZ': 'UTC',
                    'MEMBERS_UCI_DIR': str(h['uci_dir']),
                    'FAKE_NFT_LOG': str(h['nft_log']),
                    'FAKE_LOGGER_LOG': str(h['logger_log']),
                }

                r1 = run_ucode_script(exe, CLI, self._cli_args(h, 'apply', ['--time', '1704623400']),
                                      extra_lib=h['lib_dir'], env=env)
                self.assertEqual(r1.returncode, 0, f'{r1.stdout}\n{r1.stderr}')
                nft1 = h['nft_log'].read_text()
                self.assertIn('00:11:22:33:44:01', nft1)
                self.assertNotIn('00:AA:BB:CC:DD:01', nft1)
                self.assertEqual(h['flush_file'].read_text(), '192.168.1.70')

                h['flush_file'].write_text('')
                r2 = run_ucode_script(exe, CLI, self._cli_args(h, 'apply', ['--time', '1704624000']),
                                      extra_lib=h['lib_dir'], env=env)
                self.assertEqual(r2.returncode, 0, f'{r2.stdout}\n{r2.stderr}')
                self.assertEqual(h['flush_file'].read_text(), '')

                h['nft_log'].write_text('')
                r3 = run_ucode_script(exe, CLI, self._cli_args(h, 'apply', ['--time', '1704625500']),
                                      extra_lib=h['lib_dir'], env=env)
                self.assertEqual(r3.returncode, 0, f'{r3.stdout}\n{r3.stderr}')
                nft3 = h['nft_log'].read_text()
                self.assertIn('flush set inet fw4 paused_macs', nft3)
                self.assertNotIn('00:11:22:33:44:01', nft3)
                self.assertIn("option pause_until '0'", (h['uci_dir'] / 'easywrt-members').read_text())
                self.assertIn('resumed expired member=kid', h['logger_log'].read_text())

                h['nft_log'].write_text('')
                r4 = run_ucode_script(exe, CLI, self._cli_args(h, 'apply', ['--time', '1704663000']),
                                      extra_lib=h['lib_dir'], env=env)
                self.assertEqual(r4.returncode, 0, f'{r4.stdout}\n{r4.stderr}')
                self.assertIn('00:11:22:33:44:01', h['nft_log'].read_text())
                self.assertIn('paused schedule member=kid', h['logger_log'].read_text())


if __name__ == '__main__':
    unittest.main()
