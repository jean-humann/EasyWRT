import calendar
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
USR = ROOT / 'overlay/usr'
def _discover_bins():
    found = []
    seen = set()
    env_bin = os.environ.get('UCODE_BIN')
    if env_bin:
        p = Path(env_bin)
        if p.is_file() and (p.parent / 'fs.so').exists():
            rp = p.resolve()
            seen.add(rp)
            found.append(rp)
    for pattern in ('.work/ctest*/ucode', '.work/ucode-src/build/ucode'):
        for p in sorted(ROOT.glob(pattern)):
            if p.is_file() and (p.parent / 'fs.so').exists():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(p)
    return found


BINS = _discover_bins()
PWN = os.path.join(tempfile.gettempdir(), 'easywrt-timeline-pwn')


def ts(y, mo, d, h=0, mi=0, s=0):
    return calendar.timegm((y, mo, d, h, mi, s))


@unittest.skipUnless(BINS, 'requires local ucode with fs.so')
class TimelineTest(unittest.TestCase):
    def run_case(self, binary, lines, history=None, marker=False, extra=None, tz='UTC', files=None):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mod_dir = base / 'cortex'
            mod_dir.mkdir()
            src = (USR / 'share/ucode/cortex/timeline.uc').read_text()
            logfile = base / 'logread'
            logfile.write_text(f'#!/bin/sh\ncat "{base / "fixture"}"\n')
            logfile.chmod(0o700)
            history_path = mod_dir / 'eventhistory.uc'
            marker_path = base / 'events.enabled'
            if marker:
                marker_path.write_text('')
            if history is not None:
                history_path.write_text(f'export function history() {{ return {json.dumps(history)}; }};\n')
            src = (src.replace("const LOGREAD = '/sbin/logread';", f"const LOGREAD = '{logfile}';")
                      .replace("const HISTORY = '/usr/share/ucode/cortex/eventhistory.uc';", f"const HISTORY = '{history_path}';")
                      .replace("const MARKER = '/etc/easywrt-analytics/events.enabled';", f"const MARKER = '{marker_path}';"))
            (mod_dir / 'timeline.uc').write_text(src)
            (base / 'fixture').write_text('\n'.join(lines) + ('\n' if lines else ''))
            for rel, content in (files or {}).items():
                target = base / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
            expr = (extra or 'import { snapshot } from "cortex.timeline"; print(snapshot());').replace('__BASE__', str(base))
            res = subprocess.check_output(
                [str(binary), '-L', str(binary.parent / '*.so'), '-L', str(base / '*.uc'), '-e', expr],
                env=dict(os.environ, TZ=tz), timeout=5)
            return json.loads(res), base

    def test_ucode_bin_discovery_keeps_absolute_path(self):
        old = os.environ.get('UCODE_BIN')
        try:
            rel = os.path.relpath(str(BINS[0]), str(ROOT))
            os.environ['UCODE_BIN'] = rel
            found = _discover_bins()
            self.assertTrue(found)
            self.assertTrue(Path(str(found[0])).is_absolute(), str(found[0]))
            self.assertEqual(Path(str(found[0])).resolve(), Path(str(BINS[0])).resolve())
        finally:
            if old is None:
                os.environ.pop('UCODE_BIN', None)
            else:
                os.environ['UCODE_BIN'] = old

    def test_categories_sanitized_and_bounded(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                lines = [
                    'Mon Jan  1 10:00:00 2026 daemon.notice netifd: Network device \'eth0\' link is up',
                    'Mon Jan  1 10:00:01 2026 kern.info kernel: [  1.0] br-lan: port 1(lan1) entered forwarding state',
                    'Mon Jan  1 10:00:02 2026 kern.info kernel: eth0: Link is Up - 1Gbps/Full',
                    'Mon Jan  1 10:00:03 2026 daemon.info hostapd: wlan0: STA AA:BB:CC:DD:EE:FF IEEE 802.11: authenticated password=supersecret',
                    'Mon Jan  1 10:00:04 2026 daemon.info hostapd: wlan0: AP-STA-CONNECTED aa:bb:cc:dd:ee:ff signal -55 dBm',
                    'Mon Jan  1 10:00:05 2026 daemon.info hostapd: wlan0: AP-STA-DISCONNECTED aa:bb:cc:dd:ee:ff',
                    'Mon Jan  1 10:00:06 2026 daemon.info dnsmasq-dhcp[42]: DHCPACK(br-lan) 192.168.1.5 aa:bb:cc:dd:ee:ff secret-hostname',
                    'Mon Jan  1 10:00:07 2026 daemon.info dnsmasq-dhcp[42]: DHCPDISCOVER(br-lan) aa:bb:cc:dd:ee:ff',
                    'Mon Jan  1 10:00:08 2026 daemon.notice netifd: Interface \'wan\' is up',
                    'Mon Jan  1 10:00:09 2026 daemon.info udhcpc[99]: lease of 203.0.113.4 obtained from 192.0.2.1',
                    'Mon Jan  1 10:00:10 2026 daemon.notice netifd: Interface \'wg0\' is up',
                    'Mon Jan  1 10:00:11 2026 daemon.info wg-check: wg0 handshake stale',
                    'Mon Jan  1 10:00:12 2026 daemon.info easywrt-mesh-recover: No stations on phy0-mesh0 after boot; requesting mesh reconnect',
                    'Mon Jan  1 10:00:13 2026 daemon.info dnsmasq[42]: started, version 2.90',
                    'Mon Jan  1 10:00:14 2026 daemon.notice easywrt-nlbwmon-watchdog: nlbwmon pid 123 unresponsive; restarting service',
                    'Mon Jan  1 10:00:15 2026 kern.info kernel: reboot: Restarting system',
                    f'Mon Jan  1 10:00:16 2026 daemon.err evil: $(touch {PWN}) token=supersecret',
                    'Mon Jan  1 10:00:17 2026 daemon.info hostapd: wlan0: STA bad:mac:address IEEE 802.11: authenticated',
                    'Mon Jan  1 10:00:18 2026 daemon.info easywrt-$(x): started, version 1',
                ]
                doc, base = self.run_case(binary, lines)
                self.assertEqual(set(doc), {'events', 'persistent', 'truncated', 'time'})
                self.assertFalse(doc['persistent'])
                self.assertFalse(doc['truncated'])
                events = doc['events']
                self.assertTrue(events)
                self.assertEqual(events[0]['time'], ts(2026, 1, 1, 10, 0, 15))
                blob = json.dumps(doc)
                self.assertNotIn('supersecret', blob)
                self.assertNotIn('secret-hostname', blob)
                self.assertNotIn('evil', blob)
                self.assertNotIn('bad:mac', blob)
                self.assertNotIn('easywrt-$(x)', blob)
                self.assertFalse(Path(PWN).exists())
                by_cat = {}
                for e in events:
                    self.assertEqual(set(e), {'time', 'category', 'device', 'action', 'detail', 'signal', 'source'})
                    self.assertIn(e['category'], {'device', 'wifi', 'internet', 'vpn', 'system', 'port'})
                    self.assertIsInstance(e['time'], int)
                    self.assertIsInstance(e['device'], str)
                    self.assertIsInstance(e['action'], str)
                    self.assertIsInstance(e['detail'], str)
                    by_cat.setdefault(e['category'], []).append(e)
                for cat in ('device', 'wifi', 'internet', 'vpn', 'system', 'port'):
                    self.assertIn(cat, by_cat)
                wifi = by_cat['wifi']
                self.assertTrue(any(e['device'] == 'aa:bb:cc:dd:ee:ff' and e['action'] == 'Connected' and e['signal'] == -55 for e in wifi))
                self.assertTrue(any(e['action'] == 'Authenticated' for e in wifi))
                self.assertTrue(any(e['action'] == 'Disconnected' for e in wifi))
                self.assertTrue(any(e['action'] == 'Mesh reconnect requested' and e['device'] == 'phy0-mesh0' for e in wifi))
                device = by_cat['device']
                self.assertTrue(any(e['device'] == 'aa:bb:cc:dd:ee:ff' and e['action'] == 'Address assigned' and '192.168.1.5' in e['detail'] for e in device))
                internet = by_cat['internet']
                self.assertTrue(any(e['device'] == 'wan' and e['action'] == 'WAN up' for e in internet))
                self.assertTrue(any(e['device'] == 'wan' and e['action'] == 'WAN lease obtained' and e['detail'] == '203.0.113.4' for e in internet))
                vpn = by_cat['vpn']
                self.assertTrue(any(e['device'] == 'wg0' and e['action'] == 'VPN up' for e in vpn))
                self.assertTrue(any(e['device'] == 'wg0' and e['action'] == 'VPN down' and e['source'] == 'wg-check' for e in vpn))
                system = by_cat['system']
                self.assertTrue(any(e['action'] == 'Rebooting' for e in system))
                self.assertTrue(any(e['device'] == 'dnsmasq' and e['action'] == 'Service started' for e in system))
                self.assertTrue(any(e['device'] == 'nlbwmon' and e['action'] == 'Service restarted' for e in system))
                port = by_cat['port']
                self.assertTrue(any(e['device'] == 'eth0' and e['action'] == 'Link up' for e in port))
                self.assertTrue(any(e['device'] == 'lan1' and e['action'] == 'Port enabled' for e in port))

                # Input bound: 450 events -> newest 400 kept, truncated flagged.
                many = [f'Mon Jan  1 11:{i // 60:02d}:{i % 60:02d} 2026 daemon.notice netifd: Interface \'wan\' is up' for i in range(450)]
                bounded, _ = self.run_case(binary, many)
                self.assertEqual(len(bounded['events']), 400)
                self.assertTrue(bounded['truncated'])
                self.assertEqual(bounded['events'][0]['time'], ts(2026, 1, 1, 11, 7, 29))
                self.assertEqual(bounded['events'][-1]['time'], ts(2026, 1, 1, 11, 0, 50))

                # History is bounded too, keeping the newest entries.
                many_history = [
                    {'time': ts(2026, 1, 1, 9, 0, 0) + i, 'category': 'system', 'device': 'router',
                     'action': 'History event', 'detail': '', 'signal': None, 'source': 'history'}
                    for i in range(450)
                ]
                hist, _ = self.run_case(binary, [], history=many_history)
                self.assertEqual(len(hist['events']), 400)
                self.assertTrue(hist['truncated'])
                self.assertEqual(hist['events'][0]['time'], ts(2026, 1, 1, 9, 0, 0) + 449)

    def test_wan_loss_wording_of_dhcp_and_pppoe_is_a_down_event(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                result, _ = self.run_case(binary, [
                    "Mon Jan  1 10:00:00 2026 daemon.notice netifd: Interface 'wan' has lost the connection",
                    "Mon Jan  1 10:01:00 2026 daemon.notice netifd: Interface 'wan' is now up",
                ])
                self.assertEqual([e['action'] for e in result['events']], ['WAN up', 'WAN down'])

    def test_both_date_formats_months_and_dst(self):
        zone = ZoneInfo('America/New_York')
        for binary in BINS:
            with self.subTest(binary=binary):
                local = [
                    'Sat Feb  7 12:00:00 2026 daemon.notice netifd: Interface \'wan\' is up',
                    'Wed Jul  1 12:00:00 2026 daemon.notice netifd: Interface \'wan\' is up',
                    'Thu Dec 31 23:30:00 2026 daemon.notice netifd: Interface \'wan\' is up',
                ]
                iso = [
                    '2026-02-07T12:00:00Z daemon.notice netifd: Interface \'wan\' is up',
                    '2026-07-01T12:00:00Z daemon.notice netifd: Interface \'wan\' is up',
                    '2026-12-31T23:30:00.250Z daemon.notice netifd: Interface \'wan\' is up',
                ]
                doc, _ = self.run_case(binary, local, tz='America/New_York')
                got = sorted(e['time'] for e in doc['events'])
                want = sorted(int(datetime(y, mo, d, h, mi, s, tzinfo=zone).timestamp())
                              for y, mo, d, h, mi, s in [
                                  (2026, 2, 7, 12, 0, 0),
                                  (2026, 7, 1, 12, 0, 0),
                                  (2026, 12, 31, 23, 30, 0),
                              ])
                self.assertEqual(got, want)
                # The summer value is 16:00 UTC, the winter value 17:00 UTC.
                self.assertEqual(want[1], ts(2026, 7, 1, 16, 0, 0))
                self.assertEqual(want[0], ts(2026, 2, 7, 17, 0, 0))
                doc, _ = self.run_case(binary, iso, tz='America/New_York')
                got = sorted(e['time'] for e in doc['events'])
                want = sorted([
                    ts(2026, 2, 7, 12, 0, 0),
                    ts(2026, 7, 1, 12, 0, 0),
                    ts(2026, 12, 31, 23, 30, 0),
                ])
                self.assertEqual(got, want)

    def test_openvpn_bare_and_instance_tags(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                cases = [
                    ('openvpn', 'Initialization Sequence Completed', 'VPN up'),
                    ('openvpn(client)[123]', 'Initialization Sequence Completed', 'VPN up'),
                    ('openvpn', 'process exiting', 'VPN down'),
                    ('openvpn(client)[123]', 'process exiting', 'VPN down'),
                    ('openvpn', 'Restarting openvpn', 'VPN restarted'),
                    ('openvpn(client)', 'reconnecting', 'VPN restarted'),
                ]
                lines = [
                    f'Mon Jan  1 10:00:{i:02d} 2026 daemon.notice {tag}: {msg}'
                    for i, (tag, msg, _) in enumerate(cases)
                ]
                doc, _ = self.run_case(binary, lines)
                vpn = [e for e in doc['events'] if e['category'] == 'vpn' and e['source'] == 'openvpn']
                got = sorted((e['action'], e['time']) for e in vpn)
                want = sorted((action, ts(2026, 1, 1, 10, 0, i)) for i, (_, _, action) in enumerate(cases))
                self.assertEqual(got, want)

    def test_ppp_double_space_and_remote_peer(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                lines = [
                    'Mon Jan  5 08:00:00 2026 daemon.info pppd[1234]: local  IP address 100.64.0.5',
                    'Mon Jan  5 08:00:01 2026 daemon.info pppd[1234]: remote IP address 100.64.0.6',
                    'Mon Jan  5 08:05:00 2026 daemon.info pppd[1234]: Connection terminated.',
                ]
                doc, _ = self.run_case(binary, lines)
                internet = [e for e in doc['events'] if e['category'] == 'internet']
                assigned = [e for e in internet if e['action'] == 'PPP IP assigned']
                disconnected = [e for e in internet if e['action'] == 'PPP disconnected']
                self.assertEqual([(e['device'], e['detail'], e['time']) for e in assigned],
                                 [('ppp', '100.64.0.5', ts(2026, 1, 5, 8, 0, 0))])
                self.assertEqual([(e['device'], e['detail'], e['time']) for e in disconnected],
                                 [('ppp', '', ts(2026, 1, 5, 8, 5, 0))])

    def test_logread_over_cap_keeps_newest_events(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                filler = 'x' * 4000
                lines = [
                    'Mon Jan  1 10:00:00 2026 daemon.notice netifd: Interface \'wan\' is up',
                ] + [
                    f'Mon Jan  1 10:00:01 2026 daemon.info filler: {filler}'
                    for _ in range(1100)
                ] + [
                    'Mon Jan  1 12:00:00 2026 daemon.notice netifd: Interface \'wan\' is up',
                ]
                doc, _ = self.run_case(binary, lines)
                self.assertTrue(doc['truncated'])
                times = [e['time'] for e in doc['events']]
                self.assertEqual(times, [ts(2026, 1, 1, 12, 0, 0)])
                self.assertEqual(doc['events'][0]['action'], 'WAN up')

    def test_history_dedup_persistent_and_rpc(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                line = 'Mon Jan  1 12:00:00 2026 daemon.info hostapd: wlan0: AP-STA-CONNECTED aa:bb:cc:dd:ee:ff'
                log_event = {
                    'time': ts(2026, 1, 1, 12, 0, 0), 'category': 'wifi',
                    'device': 'aa:bb:cc:dd:ee:ff', 'action': 'Connected',
                    'detail': 'wlan0', 'signal': None, 'source': 'hostapd'
                }
                history = [
                    log_event,
                    {'time': ts(2026, 1, 1, 11, 0, 0), 'category': 'vpn', 'device': 'wg0',
                     'action': 'VPN up', 'detail': '', 'signal': None, 'source': 'history'},
                    {'time': 0, 'category': 'vpn', 'device': 'bad', 'action': 'Bad'},
                    {'time': ts(2026, 1, 1, 11, 1, 0), 'category': 'bogus', 'device': 'x', 'action': 'Bad'},
                ]
                # module present, marker absent -> history read, persistent false
                doc, _ = self.run_case(binary, [line], history=history, marker=False)
                self.assertFalse(doc['persistent'])
                self.assertEqual(len([e for e in doc['events'] if e['action'] == 'Connected']), 1)
                self.assertTrue(any(e['action'] == 'VPN up' and e['source'] == 'history' for e in doc['events']))
                self.assertFalse(any(e['category'] == 'bogus' for e in doc['events']))
                # marker present, module present -> persistent true
                doc, _ = self.run_case(binary, [line], history=history, marker=True)
                self.assertTrue(doc['persistent'])
                # marker present, module absent -> persistent false
                doc, _ = self.run_case(binary, [line], history=None, marker=True)
                self.assertFalse(doc['persistent'])
                # RPC plugin returns the contract without extra keys.
                rpc = (USR / 'share/rpcd/ucode/easywrt-timeline.uc').read_text()
                expr = rpc.split("return { 'easywrt.timeline':", 1)[0] + 'print(methods.events.call({ args: {} }));'
                doc, _ = self.run_case(binary, [line], history=history, marker=True, extra=expr)
                self.assertEqual(set(doc), {'events', 'persistent', 'truncated', 'time'})
                self.assertTrue(doc['persistent'])
                self.assertTrue(any(e['action'] == 'VPN up' for e in doc['events']))
                # recent() returns a plain event array.
                doc, _ = self.run_case(binary, [line], history=history, marker=True,
                                       extra='import { recent } from "cortex.timeline"; print(recent());')
                self.assertIsInstance(doc, list)
                self.assertTrue(doc)

    def test_range_edges_and_contract(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                lines = [
                    "Mon Jan  1 10:00:00 2026 daemon.notice netifd: Interface 'wan0' is up",
                    "Mon Jan  1 10:00:10 2026 daemon.notice netifd: Interface 'wan1' is up",
                    "Mon Jan  1 10:00:20 2026 daemon.notice netifd: Interface 'wan2' is up",
                    "Mon Jan  1 10:00:30 2026 daemon.notice netifd: Interface 'wan3' is up",
                ]
                from_ts, to_ts = ts(2026, 1, 1, 10, 0, 10), ts(2026, 1, 1, 10, 0, 20)
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({from_ts}, {to_ts}));')
                doc, _ = self.run_case(binary, lines, extra=expr)
                self.assertEqual(set(doc), {'events', 'persistent', 'truncated', 'oldest', 'time'})
                self.assertEqual([e['time'] for e in doc['events']], [to_ts, from_ts])
                self.assertEqual(doc['oldest'], from_ts)
                self.assertFalse(doc['truncated'])

                # Empty range and reversed range (clock moved backwards) are safe.
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({ts(2026,1,1,9,0,0)}, {ts(2026,1,1,9,0,5)}));')
                doc, _ = self.run_case(binary, lines, extra=expr)
                self.assertEqual(doc['events'], [])
                self.assertIsNone(doc['oldest'])
                self.assertFalse(doc['truncated'])
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({to_ts}, {from_ts}));')
                doc, _ = self.run_case(binary, lines, extra=expr)
                self.assertEqual(doc['events'], [])
                self.assertFalse(doc['truncated'])

    def test_range_over_400_and_same_second_overflow(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                # 450 events in one day: snapshot keeps 400, range returns the whole day.
                many = [f"Mon Jan  1 11:{i // 60:02d}:{i % 60:02d} 2026 daemon.notice netifd: Interface 'wan{i}' is up"
                        for i in range(450)]
                day_from, day_to = ts(2026, 1, 1, 11, 0, 0), ts(2026, 1, 1, 11, 59, 59)
                snap, _ = self.run_case(binary, many)
                self.assertEqual(len(snap['events']), 400)
                self.assertTrue(snap['truncated'])
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({day_from}, {day_to}));')
                doc, _ = self.run_case(binary, many, extra=expr)
                self.assertEqual(len(doc['events']), 450)
                self.assertFalse(doc['truncated'])
                self.assertEqual(doc['oldest'], day_from)

                # A boundary second with more events than the page cap is never split.
                boundary = ts(2026, 1, 1, 10, 0, 0)
                lines = [f"Mon Jan  1 10:00:00 2026 daemon.notice netifd: Interface 'wan{i}' is up"
                         for i in range(1005)]
                lines += [
                    "Mon Jan  1 09:59:59 2026 daemon.notice netifd: Interface 'wan' is up",
                    "Mon Jan  1 09:59:59 2026 daemon.notice netifd: Interface 'wan' is down",
                ]
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({ts(2026,1,1,9,0,0)}, {ts(2026,1,1,11,0,0)}));')
                doc, _ = self.run_case(binary, lines, extra=expr)
                self.assertEqual(len(doc['events']), 1005)
                self.assertTrue(doc['truncated'])
                self.assertEqual(doc['oldest'], boundary)
                self.assertTrue(all(e['time'] == boundary for e in doc['events']))
                # Next page uses oldest - 1 and gets the remaining events.
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({ts(2026,1,1,9,0,0)}, {boundary - 1}));')
                doc, _ = self.run_case(binary, lines, extra=expr)
                self.assertEqual(len(doc['events']), 2)
                self.assertFalse(doc['truncated'])
                self.assertEqual(doc['oldest'], boundary - 1)

    def test_mixed_package_history_and_range(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                history = [
                    {'time': ts(2026, 1, 1, 9, 0, 0) + i, 'category': 'system', 'device': 'router',
                     'action': 'History event', 'detail': '', 'signal': None, 'source': 'history'}
                    for i in range(1000)
                ]
                snap, _ = self.run_case(binary, [], history=history)
                self.assertEqual(len(snap['events']), 400)
                self.assertTrue(snap['truncated'])
                expr = ('import { range } from "cortex.timeline"; '
                        f'print(range({ts(2026,1,1,8,0,0)}, {ts(2026,1,1,10,0,0)}));')
                doc, _ = self.run_case(binary, [], history=history, extra=expr)
                self.assertEqual(len(doc['events']), 1000)
                self.assertFalse(doc['truncated'])
                self.assertEqual(doc['events'][0]['time'], ts(2026, 1, 1, 9, 0, 0) + 999)
                self.assertEqual(doc['oldest'], ts(2026, 1, 1, 9, 0, 0))

    def test_incremental_matches_full_across_log_changes(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                def line(i, msg="Interface 'wan' is up"):
                    return f'Mon Jan  1 10:{i // 60:02d}:{i % 60:02d} 2026 daemon.notice netifd: {msg}'
                base = [line(i) for i in range(20)]
                base.append('Mon Jan  1 11:00:00 2026 daemon.info filler: ' + 'x' * 5000)
                cases = [
                    base,                                   # cold parse
                    list(base),                             # no new lines
                    base + [line(100), line(101)],          # append
                    base[5:] + [line(200), line(201), line(202), line(203), line(204)],  # wrap, same count
                    base[5:] + [line(200 + i) for i in range(8)],                       # wrap, growing
                    [],                                     # log cleared
                    [line(300), line(301), line(302)],      # rebuilt after clear
                    [line(300), line(301), line(302)],      # no new lines
                    [line(400 + i) for i in range(4)],      # logd restart / unrelated log
                    [line(400 + i) for i in range(4)] + [line(500 + i) for i in range(420)],  # MAX_EVENTS cap
                    [line(400 + i) for i in range(4)] + [line(500 + i) for i in range(420)],  # cap, no new
                    [line(400 + i) for i in range(4)] + [line(500 + i) for i in range(425)],  # append past cap
                ]
                big = [
                    line(600),
                ] + [
                    f'Mon Jan  1 10:00:01 2026 daemon.info filler: {"x" * 4000}'
                    for _ in range(1060)
                ] + [
                    line(601),
                ]
                cases.extend([
                    big,
                    big + [line(602)],
                    big + [line(602)],
                ])

                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    mod_dir = root / 'cortex'
                    mod_dir.mkdir()
                    src = (USR / 'share/ucode/cortex/timeline.uc').read_text()
                    current = root / 'current'
                    prefix = root / 'fixture'
                    for n, lines in enumerate(cases, 1):
                        Path(f'{prefix}.{n}').write_text('\n'.join(lines) + ('\n' if lines else ''))
                    current.write_text('')
                    logread = root / 'logread'
                    logread.write_text(f'#!/bin/sh\ncat "{current}"\n')
                    logread.chmod(0o700)
                    src = (src.replace("const LOGREAD = '/sbin/logread';", f"const LOGREAD = '{logread}';")
                              .replace("const HISTORY = '/usr/share/ucode/cortex/eventhistory.uc';",
                                       f"const HISTORY = '{root / 'missing-history.uc'}';")
                              .replace("const MARKER = '/etc/easywrt-analytics/events.enabled';",
                                       f"const MARKER = '{root / 'events.enabled'}';"))
                    (mod_dir / 'timeline.uc').write_text(src)
                    expr = (f'import * as fs from "fs"; import * as timeline from "cortex.timeline"; '
                            f'let out = []; '
                            f'for (let i = 1; i <= {len(cases)}; i++) {{ '
                            f'fs.writefile("{current}", fs.readfile("{prefix}." + i)); '
                            f'push(out, timeline.snapshot()); }} print(out);')
                    res = subprocess.check_output(
                        [str(binary), '-L', str(binary.parent / '*.so'), '-L', str(root / '*.uc'), '-e', expr],
                        env=dict(os.environ, TZ='UTC'), timeout=60)
                    got = json.loads(res)
                    self.assertEqual(len(got), len(cases))
                    for i, lines in enumerate(cases):
                        want, _ = self.run_case(binary, lines)
                        want.pop('time', None)
                        got_i = dict(got[i])
                        got_i.pop('time', None)
                        self.assertEqual(got_i, want, f'incremental mismatch at case {i + 1}')

    def test_easywrt_admins_audit_events_parsed_and_sanitized(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                lines = [
                    'Mon Jan  1 10:00:00 2026 auth.notice easywrt-admins: account_created actor=root target=alice role=network_admin',
                    'Mon Jan  1 10:00:01 2026 auth.notice easywrt-admins: account_updated actor=root target=alice role=viewer disabled=0 changed=role,display_name revoked=1',
                    'Mon Jan  1 10:00:02 2026 auth.notice easywrt-admins: account_updated actor=root target=alice role=viewer disabled=1 changed=disabled revoked=1',
                    'Mon Jan  1 10:00:03 2026 auth.notice easywrt-admins: account_updated actor=root target=alice role=viewer disabled=0 changed=disabled revoked=0',
                    'Mon Jan  1 10:00:04 2026 auth.notice easywrt-admins: password_changed actor=alice target=alice mode=self revoked=1',
                    'Mon Jan  1 10:00:05 2026 auth.notice easywrt-admins: password_changed actor=root target=alice mode=reset revoked=2',
                    'Mon Jan  1 10:00:06 2026 auth.notice easywrt-admins: session_revoked actor=root target=alice',
                    'Mon Jan  1 10:00:07 2026 auth.notice easywrt-admins: other_sessions_revoked actor=root count=3',
                    'Mon Jan  1 10:00:08 2026 auth.notice easywrt-admins: session_timeout_changed actor=root timeout=1800',
                    'Mon Jan  1 10:00:09 2026 auth.notice easywrt-admins: account_deleted actor=root target=alice revoked=1',
                    # Rejected / malformed / secret-bearing lines must be dropped completely.
                    'Mon Jan  1 10:00:10 2026 auth.notice easywrt-admins: account_created actor=root target=bob role=admin password=TopSecret123!',
                    'Mon Jan  1 10:00:11 2026 auth.notice easywrt-admins: account_created actor=root target=bob;id role=admin',
                    'Mon Jan  1 10:00:12 2026 auth.notice easywrt-admins: session_timeout_changed actor=root timeout=60',
                    'Mon Jan  1 10:00:13 2026 auth.notice easywrt-admins: session_timeout_changed actor=root timeout=999999',
                    'Mon Jan  1 10:00:14 2026 auth.notice easywrt-admins: unknown_event actor=root target=alice',
                    'Mon Jan  1 10:00:15 2026 auth.notice easywrt-admins: session_revoked actor=root target=alice ref=s_deadbeef01234567',
                    'Mon Jan  1 10:00:16 2026 auth.notice easywrt-admins: account_created actor=root actor=admin target=bob role=admin',
                    'Mon Jan  1 10:00:17 2026 auth.notice easywrt-admins: account_updated actor=root target=alice role=viewer changed=disabled revoked=1',
                    'Mon Jan  1 10:00:18 2026 auth.notice easywrt-admins: account_updated actor=root target=alice role=viewer changed=disabled disabled=2 revoked=1',
                    'Mon Jan  1 10:00:19 2026 auth.notice easywrt-admins: account_updated actor=root target=alice role=viewer changed=disabled,display_name disabled=1 revoked=1',
                ]
                doc, _ = self.run_case(binary, lines,
                    extra='import { snapshot } from "cortex.timeline"; print(snapshot({ include_admins: true }));')
                hidden, _ = self.run_case(binary, lines)
                self.assertEqual([e for e in hidden['events'] if e['source'] == 'easywrt-admins'], [])
                events = [e for e in doc['events'] if e['source'] == 'easywrt-admins']
                self.assertEqual(len(events), 11)
                for e in events:
                    self.assertEqual(e['category'], 'system')
                    self.assertEqual(e['device'], 'admins')
                    self.assertIsNone(e['signal'])
                blob = json.dumps(doc)
                self.assertNotIn('TopSecret123!', blob)
                self.assertNotIn('bob;id', blob)
                self.assertNotIn('unknown_event', blob)
                self.assertNotIn('deadbeef', blob)
                by_time = {e['time']: (e['action'], e['detail']) for e in events}
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 0)],
                                 ('Admin account created', 'alice (Network Admin) by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 1)],
                                 ('Admin account updated', 'alice (role, display name) by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 2)],
                                 ('Admin account disabled', 'alice by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 3)],
                                 ('Admin account enabled', 'alice by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 4)],
                                 ('Admin password changed', 'alice'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 5)],
                                 ('Admin password reset', 'alice by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 6)],
                                 ('Admin session signed out', 'alice by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 7)],
                                 ('Other admin sessions signed out', '3 sessions by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 8)],
                                 ('Session timeout updated', '30 min by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 9)],
                                 ('Admin account deleted', 'alice by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 19)],
                                 ('Admin account updated', 'alice (disabled, display name) by root'))
                blob = json.dumps(doc)
                self.assertNotIn('actor=admin', blob)
                self.assertNotIn('disabled=2', blob)

    def test_admin_events_filtered_before_snapshot_and_range_limits(self):
        from datetime import timedelta
        def stamp(dt):
            return dt.strftime('%a %b %e %H:%M:%S %Y')
        base_admin = datetime(2026, 1, 1, 10, 0, 0)
        base_normal = datetime(2026, 1, 1, 9, 0, 0)
        admin_lines = [
            f'{stamp(base_admin + timedelta(seconds=i))} auth.notice easywrt-admins: account_created actor=root target=u{i} role=viewer'
            for i in range(1005)
        ]
        normal_lines = [
            f'{stamp(base_normal + timedelta(seconds=i))} daemon.notice netifd: Interface \'wan{i}\' is up'
            for i in range(5)
        ]
        lines = admin_lines + normal_lines
        from_ts, to_ts = ts(2026, 1, 1, 8, 0, 0), ts(2026, 1, 1, 11, 0, 0)
        expr = (
            'import { snapshot, range, recent } from "cortex.timeline"; '
            'print({ viewer: snapshot(), admin: snapshot({ include_admins: true }), '
            f'viewer_range: range({from_ts}, {to_ts}), '
            f'admin_range: range({from_ts}, {to_ts}, {{ include_admins: true }}), '
            'recent_admin: length(filter(recent(), (e) => e.source == "easywrt-admins")), '
            'recent_all: length(recent()) });'
        )
        for binary in BINS:
            with self.subTest(binary=binary):
                doc, _ = self.run_case(binary, lines, extra=expr)
                viewer = doc['viewer']
                self.assertEqual(len(viewer['events']), 5)
                self.assertFalse(viewer['truncated'])
                self.assertTrue(all(e['source'] != 'easywrt-admins' for e in viewer['events']))
                admin = doc['admin']
                self.assertEqual(len(admin['events']), 400)
                self.assertTrue(admin['truncated'])
                self.assertTrue(any(e['source'] == 'easywrt-admins' for e in admin['events']))

                vr = doc['viewer_range']
                self.assertEqual(len(vr['events']), 5)
                self.assertFalse(vr['truncated'])
                self.assertEqual(vr['oldest'], ts(2026, 1, 1, 9, 0, 0))
                self.assertTrue(all(e['source'] != 'easywrt-admins' for e in vr['events']))
                ar = doc['admin_range']
                self.assertEqual(len(ar['events']), 1000)
                self.assertTrue(ar['truncated'])
                self.assertTrue(any(e['source'] == 'easywrt-admins' for e in ar['events']))
                self.assertEqual(doc['recent_admin'], 1005)

    def test_admin_audit_events_require_easywrt_admins_permission(self):
        for binary in BINS:
            with self.subTest(binary=binary):
                lines = [
                    'Mon Jan  1 10:00:00 2026 auth.notice easywrt-admins: account_created actor=root target=alice role=network_admin',
                    "Mon Jan  1 10:00:01 2026 daemon.notice netifd: Interface 'wan' is up",
                ]
                fake_ubus = r"""
'use strict';
let allow = { sid_admin: true, sid_network_admin: false, sid_viewer: false, sid_error: false };
function connect() {
    return {
        defer: (obj, method, params, cb) => {
            if (obj == 'session' && method == 'access') {
                if (params?.ubus_rpc_session == 'sid_error') {
                    cb(4, null);
                    return true;
                }
                let ok = params?.scope == 'ubus' && params?.object == 'easywrt.admins' &&
                    params?.function == 'list' && allow[params?.ubus_rpc_session] === true;
                cb(0, { access: ok });
                return true;
            }
            cb(1, null);
            return false;
        },
        disconnect: () => {}
    };
}
return { connect };
"""
                plugin_src = (USR / 'share/rpcd/ucode/easywrt-timeline.uc').read_text()
                expr = r"""
let plugin = loadfile('__BASE__/easywrt-timeline.uc')();
let obj = plugin['easywrt.timeline'];
let out = {};
for (let role in [ 'admin', 'network_admin', 'viewer', 'error', 'none' ]) {
    let sid = role == 'none' ? '' : 'sid_' + role;
    for (let rangeMode in [ false, true ]) {
        let reply = null;
        let args = { ubus_rpc_session: sid };
        if (rangeMode) {
            args.from = __FROM__;
            args.to = __TO__;
        }
        let req = { args: args, reply: (r) => { reply = r; } };
        let direct = obj.events.call(req);
        if (reply == null && direct != null) reply = direct;
        out[role + (rangeMode ? '_range' : '')] = reply;
    }
}
print(out);
"""
                expr = expr.replace('__FROM__', str(ts(2026, 1, 1, 9, 0, 0))).replace('__TO__', str(ts(2026, 1, 1, 11, 0, 0)))
                doc, _ = self.run_case(binary, lines, files={
                    'ubus.uc': fake_ubus,
                    'easywrt-timeline.uc': plugin_src,
                }, extra=expr)
                for role in ('admin', 'admin_range'):
                    admin_events = [e for e in doc[role]['events'] if e['source'] == 'easywrt-admins']
                    self.assertEqual(len(admin_events), 1, role)
                    self.assertTrue(any(e['action'] == 'WAN up' for e in doc[role]['events']), role)
                for role in ('network_admin', 'viewer', 'error', 'none'):
                    for key in (role, role + '_range'):
                        self.assertEqual([e for e in doc[key]['events'] if e['source'] == 'easywrt-admins'], [], key)
                        self.assertTrue(any(e['action'] == 'WAN up' for e in doc[key]['events']), key)

    def test_easywrt_admins_ssh_audit_events_parsed_and_sanitized(self):
        fp1 = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG'
        fp2 = 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/ABCDE'
        for binary in BINS:
            with self.subTest(binary=binary):
                lines = [
                    f'Mon Jan  1 10:10:00 2026 auth.notice easywrt-admins: ssh_key_added actor=root type=ssh-ed25519 fp={fp1}',
                    f'Mon Jan  1 10:10:01 2026 auth.notice easywrt-admins: ssh_key_added actor=admin2 type=sk-ssh-ed25519@openssh.com fp={fp2}',
                    f'Mon Jan  1 10:10:02 2026 auth.notice easywrt-admins: ssh_key_deleted actor=root type=ssh-ed25519 fp={fp1}',
                    'Mon Jan  1 10:10:03 2026 auth.notice easywrt-admins: ssh_settings_updated actor=root enable=1 password_auth=0 root_password_auth=0 lan_only=1 scope=lan',
                    'Mon Jan  1 10:10:04 2026 auth.notice easywrt-admins: ssh_settings_updated actor=admin2 enable=0 password_auth=1 root_password_auth=1 lan_only=0 scope=all',
                    'Mon Jan  1 10:10:10 2026 auth.notice easywrt-admins: ssh_settings_updated actor=root enable=1 password_auth=1 root_password_auth=1 lan_only=0 scope=custom',
                    'Mon Jan  1 10:10:11 2026 auth.notice easywrt-admins: ssh_settings_updated actor=root enable=1 password_auth=1 root_password_auth=1 lan_only=0 scope=bogus',
                    # Malformed / unexpected / secret-bearing lines must be rejected.
                    f'Mon Jan  1 10:10:05 2026 auth.notice easywrt-admins: ssh_key_added actor=root type=ssh-dss fp={fp1}',
                    'Mon Jan  1 10:10:06 2026 auth.notice easywrt-admins: ssh_key_added actor=root type=ssh-ed25519 fp=SHA256:short',
                    f'Mon Jan  1 10:10:07 2026 auth.notice easywrt-admins: ssh_key_added actor=root type=ssh-ed25519 fp={fp1} blob=AAAAB3SecretBlob',
                    'Mon Jan  1 10:10:08 2026 auth.notice easywrt-admins: ssh_settings_updated actor=root enable=2 password_auth=0 root_password_auth=0 lan_only=1',
                    'Mon Jan  1 10:10:09 2026 auth.notice easywrt-admins: ssh_settings_updated actor=root enable=1 password_auth=0',
                ]
                doc, _ = self.run_case(binary, lines,
                    extra='import { snapshot } from "cortex.timeline"; print(snapshot({ include_admins: true }));')
                events = [e for e in doc['events'] if e['source'] == 'easywrt-admins']
                self.assertEqual(len(events), 6)
                for e in events:
                    self.assertEqual(e['category'], 'system')
                    self.assertEqual(e['device'], 'admins')
                    self.assertIsNone(e['signal'])
                blob = json.dumps(doc)
                self.assertNotIn('ssh-dss', blob)
                self.assertNotIn('AAAAB3SecretBlob', blob)
                self.assertNotIn('SHA256:short', blob)
                by_time = {e['time']: (e['action'], e['detail']) for e in events}
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 10, 0)],
                                 ('SSH key added', f'ssh-ed25519 ({fp1}) by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 10, 1)],
                                 ('SSH key added', f'sk-ssh-ed25519@openssh.com ({fp2}) by admin2'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 10, 2)],
                                 ('SSH key removed', f'ssh-ed25519 ({fp1}) by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 10, 3)],
                                 ('SSH settings updated', 'SSH enabled, password auth off, root password off, LAN only by root'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 10, 4)],
                                 ('SSH settings updated', 'SSH disabled by admin2'))
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 10, 10)],
                                 ('SSH settings updated', 'SSH enabled, password auth on, root password on, custom interface by root'))
                self.assertNotIn(ts(2026, 1, 1, 10, 10, 11), by_time)

    def test_acl_only_reads_events(self):
        acl = json.loads((USR / 'share/rpcd/acl.d/easywrt-timeline.json').read_text())['easywrt-timeline']
        self.assertEqual(acl['read'], {'ubus': {
            'easywrt.timeline': ['events', 'state', 'changes'],
            'easywrt.analytics': ['status'],
        }})
        self.assertNotIn('write', acl)
        self.assertNotIn('file', acl)
        self.assertNotIn('exec', acl)
        self.assertNotIn('uci', acl)


if __name__ == '__main__':
    unittest.main()
