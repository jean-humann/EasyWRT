"""Host test for etc/init.d/cortex-block with stubbed nft, ip and UCI.

Adapted from luci-cortex tests/block/run.sh by dtechterminal (Apache-2.0).
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INIT = ROOT / 'overlay/etc/init.d/cortex-block'
SERVICES = ROOT / 'overlay/usr/libexec/easywrt-services'
BUILDS = [p for p in (ROOT / '.work/ctest', ROOT / '.work/ctest25') if (p / 'ucode').is_file()]

MAC = '02:00:00:00:00:AA'
RULE = {'src': '*', 'src_mac': MAC, 'dest': '*', 'target': 'REJECT', 'proto': 'all'}
ACTIVE = 'ether saddr 02:00:00:00:00:aa counter jump handle_reject'
NEIGH = '''192.0.2.10 dev br-lan lladdr 02:00:00:00:00:aa REACHABLE
192.0.2.11 dev br-lan lladdr 02:00:00:00:00:bb REACHABLE
192.0.2.12 dev br-lan  FAILED
2001:db8::10 dev br-lan lladdr 02:00:00:00:00:aa STALE
'''
FUNCTIONS = '''config_load() { :; }
config_foreach() { for s in "$STUB"/rule*; do "$1" "${s##*/}"; done; }
config_get() { eval "$1=\\$(sed -n 's/^$3=//p' \\"\\$STUB/$2\\")"; }
'''


class Service(unittest.TestCase):
    def test_core_starts_and_stops_the_service(self):
        services = SERVICES.read_text()
        self.assertIn('start_one block\n', services)
        self.assertIn('for name in live block; do', services)
        self.assertIn('procd_add_reload_trigger "firewall"', INIT.read_text())


@unittest.skipUnless(BUILDS, 'local ucode builds not found')
class Block(unittest.TestCase):
    def run_init(self, code, *args, rules=(RULE,), chain=ACTIVE, neigh=NEIGH, ready=2, ucode=None,
                 conntrack='/dev/stdout'):
        """Returns what reaches the conntrack file; '\\n?' marks each address check."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'bin').mkdir()
            for i, rule in enumerate(rules):
                (tmp / f'rule{i}').write_text(''.join(f'{k}={v}\n' for k, v in rule.items()))
            (tmp / MAC).touch()  # what a src_mac of * would expand to
            (tmp / 'chain').write_text(chain + '\n')
            (tmp / 'neigh').write_text(neigh)
            (tmp / 'functions.sh').write_text(FUNCTIONS)
            stubs = {
                'nft': f'echo x >> "$STUB/looks"\n[ $(wc -l < "$STUB/looks") -lt {ready} ] || cat "$STUB/chain"',
                'ip': 'cat "$STUB/neigh"',
                'sleep': ':',
                'ucode': ucode or f'printf "\\n?"\nexec "{BUILDS[0]}/ucode" "$@"',
            }
            for name, body in stubs.items():
                (tmp / 'bin' / name).write_text('#!/bin/sh\n' + body + '\n')
                (tmp / 'bin' / name).chmod(0o755)
            env = dict(os.environ, STUB=str(tmp), PATH=f'{tmp}/bin:{os.environ["PATH"]}',
                       CORTEX_FUNCTIONS=str(tmp / 'functions.sh'), CORTEX_CONNTRACK=str(conntrack))
            done = subprocess.run(['sh', '-c', f'. "$0"; {code}', INIT, *args], env=env, cwd=tmp,
                                  check=True, capture_output=True, text=True, timeout=30)
            self.assertEqual(done.stderr, '')
            return done.stdout

    def test_ends_ipv4_and_ipv6_of_the_blocked_device_only(self):
        self.assertEqual(self.run_init('end_open'), '\n?192.0.2.10\n?2001:db8::10')
        for change in ({'target': 'DROP'}, {'proto': '0'}, {'family': 'any'}):
            with self.subTest(change):
                chain = ACTIVE.replace('jump handle_reject', 'drop') if 'target' in change else ACTIVE
                self.assertEqual(self.run_init('end_open', rules=[{**RULE, **change}], chain=chain),
                                 '\n?192.0.2.10\n?2001:db8::10')

    def test_rules_that_do_not_block_the_whole_device(self):
        for change in ({'enabled': '0'}, {'src': 'lan'}, {'dest': 'wan'}, {'target': 'ACCEPT'},
                       {'proto': ''}, {'proto': 'tcp udp'}, {'proto': 'tcpudp'}, {'proto': 'udp'},
                       {'dest_port': '80'}, {'device': 'br-lan'}, {'start_time': '21:00:00'},
                       {'family': 'ipv4'}, {'src_mac': ''}, {'src_mac': '!' + MAC}):
            with self.subTest(change):
                self.assertEqual(self.run_init('end_open', rules=[{**RULE, **change}]), '')

    def test_vpn_rule_ends_only_ipv6(self):
        vpn = {**RULE, 'src': 'lan', 'dest': 'wan', 'family': 'ipv6', 'cortex_vpn': 'ewvpn_1'}
        old = ACTIVE.replace('handle_reject', 'reject_to_wan')
        chain = f'meta nfproto ipv6 {old} comment "!fw4: ewvpn_1_v6_2"'
        self.assertEqual(self.run_init('end_open', rules=[vpn], chain=chain), '\n?2001:db8::10')
        for change in ({'family': 'ipv4'}, {'enabled': '0'}, {'cortex_vpn': ''}, {'src_mac': ''}):
            with self.subTest(change):
                self.assertEqual(self.run_init('end_open', rules=[{**vpn, **change}], chain=chain), '')

    def test_vpn_wait_ignores_other_rules_of_the_device(self):
        vpn = {**RULE, 'src': 'lan', 'dest': 'wan', 'family': 'ipv6', 'cortex_vpn': 'ewvpn_1'}
        for chain in (ACTIVE, f'meta nfproto ipv4 {ACTIVE} comment "!fw4: ewvpn_1_v4_1"',
                      f'meta nfproto ipv6 tcp dport 25 {ACTIVE} comment "!fw4: No mail"'):
            with self.subTest(chain):
                self.assertEqual(self.run_init('end_open', rules=[vpn], chain=chain), '')

    def test_malformed_macs_are_not_looked_up(self):
        for src_mac in ('*', '?' * 17, '[0]' + MAC[1:], 'a', ':', MAC[:-1], MAC + ':', MAC + ':00'):
            with self.subTest(src_mac=src_mac):
                self.assertEqual(self.run_init('end_open; [ ! -e "$STUB/looks" ] || echo looked',
                                               rules=[{**RULE, 'src_mac': src_mac}]), '')
        self.assertEqual(self.run_init('end_open', rules=[{**RULE, 'src_mac': f'* a {MAC}'}]),
                         '\n?192.0.2.10\n?2001:db8::10')

    def test_conntrack_file_missing_or_not_writable(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / 'nf_conntrack'
            self.assertEqual(self.run_init('end_open; flush 192.0.2.10; [ ! -e "$STUB/looks" ] || echo looked',
                                           conntrack=missing), '')
            self.assertFalse(missing.exists())
            # opening a directory for writing fails, even for root
            self.assertEqual(self.run_init('flush 192.0.2.10', conntrack=tmp), '\n?')

    def test_waits_for_an_active_blocking_rule(self):
        self.assertEqual(self.run_init('end_open', chain=''), '')
        self.assertEqual(self.run_init('end_open', chain=ACTIVE.replace('jump handle_reject', 'accept')), '')
        # a rule that never shows up does not hold back the next device
        missing = {**RULE, 'src_mac': '02:00:00:00:00:cc'}
        self.assertEqual(self.run_init('end_open', rules=[missing, RULE]), '\n?192.0.2.10\n?2001:db8::10')

    def test_device_without_an_address(self):
        self.assertEqual(self.run_init('end_open', neigh='192.0.2.12 dev br-lan  FAILED\n'), '')

    def test_never_writes_anything_but_an_address(self):
        for address in ('', ' ', '\n', '192.0.2.10 ', '192.0.2.10\n', '192.0.2.0/24', '2001:db8::g', '-x',
                        'fe80::1%br-lan', 'fe80::1%br-lan\n', 'fe80::1%br-lan '):
            with self.subTest(address=address):
                self.assertEqual(self.run_init('flush "$1"', address), '')
        for address in ('f', '.', ':', '1.2.3', '192.0.2.256', '1:2', 'dead'):
            with self.subTest(address=address):
                self.assertEqual(self.run_init('flush "$1"', address), '\n?')
        for address in ('192.0.2.10', '2001:db8::10', 'fe80::1'):
            with self.subTest(address=address):
                self.assertEqual(self.run_init('flush "$1"', address), '\n?' + address)

    def test_skips_when_the_address_cannot_be_checked(self):
        self.assertEqual(self.run_init('end_open', ucode='exit 127'), '')


if __name__ == '__main__':
    unittest.main()
