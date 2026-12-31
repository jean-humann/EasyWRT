"""Security and packaging invariants for least-privilege RBAC ACL profiles."""
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'overlay'
ACL_DIR = OVERLAY / 'usr/share/rpcd/acl.d'

NEW_CORE_ACLS = (
    'easywrt-monitoring.json',
    'easywrt-network.json',
    'easywrt-system.json',
    'easywrt-self.json',
)

SECRET_UCI_CONFIGS = {
    'wireless',
    'network',
    'dropbear',
    'uhttpd',
    'acme',
    'ttyd',
    'rpcd',
    'shadow',
}


def load_acl(filename):
    data = json.loads((ACL_DIR / filename).read_text())
    stem = Path(filename).stem
    assert list(data.keys()) == [stem], f'{filename}: unexpected top-level keys {list(data.keys())}'
    return data[stem]


class RbacAclTest(unittest.TestCase):
    def test_all_acl_files_parse_and_match_stem(self):
        for path in sorted(ACL_DIR.glob('*.json')):
            with self.subTest(file=path.name):
                data = json.loads(path.read_text())
                self.assertEqual(list(data.keys()), [path.stem])
                entry = data[path.stem]
                self.assertIsInstance(entry.get('description'), str)
                self.assertTrue(entry['description'].strip())

    def test_monitoring_acl_is_strictly_readonly_without_secrets_or_cgi_io(self):
        acl = load_acl('easywrt-monitoring.json')
        self.assertIn('read', acl)
        self.assertNotIn('write', acl)

        read = acl['read']
        self.assertNotIn('uci', read)
        self.assertNotIn('cgi-io', read)
        self.assertNotIn('cgi-io', json.dumps(acl))

        ubus = read['ubus']
        self.assertNotIn('uci', ubus)
        for forbidden in (
            'easywrt.backup',
            'easywrt.addons',
            'easywrt.update',
            'easywrt.admins',
            'cortex.wan',
            'luci.ddns',
            'luci.upnp',
        ):
            self.assertNotIn(forbidden, ubus)

        self.assertEqual(set(ubus['system']), {'board', 'info'})
        self.assertEqual(set(ubus['network.interface']), {'dump'})
        self.assertEqual(set(ubus['network.device']), {'status'})
        self.assertNotIn('network.wireless', ubus)
        self.assertEqual(set(ubus['cortex.live']), {':subscribe', 'sample', 'history'})
        self.assertEqual(set(ubus['cortex.isp']), {'status', 'wans'})
        self.assertEqual(set(ubus['easywrt.sqm']), {'status'})
        self.assertEqual(
            set(ubus['luci-rpc']),
            {'getNetworkDevices', 'getHostHints', 'getDHCPLeases'},
        )
        self.assertEqual(
            set(ubus['luci']),
            {'getBuiltinEthernetPorts', 'getConntrackList', 'getTimezones', 'getLEDs'},
        )
        self.assertEqual(
            set(ubus['iwinfo']),
            {'info', 'assoclist', 'freqlist', 'txpowerlist', 'countrylist'},
        )
        self.assertEqual(set(ubus['cortex.hw']), {'offload', 'hardware', 'processes', 'lldp'})
        self.assertEqual(set(ubus['cortex.health']), {'status'})
        self.assertEqual(set(ubus['easywrt']), {'dependencies', 'health', 'roams'})
        self.assertNotIn('wake', ubus['easywrt'])
        self.assertEqual(set(ubus['cortex.fw']), {'counters'})
        self.assertEqual(set(ubus['file']), {'read', 'list', 'exec'})
        self.assertEqual(set(ubus['cortex.clientid']), {'list', 'history'})
        self.assertEqual(set(ubus['cortex.latency']), {'status', 'history'})
        self.assertEqual(set(ubus['cortex.speedtest']), {'status', 'history', 'get_schedule'})
        self.assertEqual(set(ubus['easywrt.timeline']), {'events', 'state', 'changes'})
        self.assertEqual(
            set(ubus['easywrt.analytics']),
            {'status', 'routes', 'lookup', 'flows', 'summary', 'geoip_status'},
        )
        self.assertEqual(set(ubus['easywrt.activity']), {'snapshot', 'uploaded'})
        self.assertEqual(set(ubus['easywrt.cloud']), {'usage', 'summary'})
        self.assertNotIn('status', ubus['easywrt.cloud'])
        self.assertEqual(set(ubus['easywrt.logs']), {'events'})
        self.assertEqual(set(ubus['easywrt.wireless']), {'status'})
        self.assertNotIn('network.wireless', ubus)
        self.assertEqual(
            set(ubus['luci-rpc']),
            {'getNetworkDevices', 'getHostHints', 'getDHCPLeases'},
        )

        files = read['file']
        allowed_file_prefixes = (
            '/sys/devices/system/cpu/',
            '/sys/class/net/',
            '/sys/devices/virtual/net/',
            '/sys/devices/',
            '/sbin/ip -',
        )
        for path, perms in files.items():
            self.assertTrue(
                path.startswith(allowed_file_prefixes),
                f'Unexpected file path in monitoring ACL: {path}',
            )
            self.assertNotIn('write', perms)
            self.assertFalse(path.startswith('/etc/'))
            self.assertNotIn('backup', path)
        self.assertNotIn('/sbin/logread', files)
        self.assertIn('/sbin/ip -[46] route show table all', files)

    def test_network_acl_scoped_to_network_configs_and_rpcs(self):
        acl = load_acl('easywrt-network.json')
        expected_uci = {'network', 'dhcp', 'firewall', 'upnpd', 'ddns'}
        self.assertEqual(set(acl['read']['uci']), expected_uci)
        self.assertEqual(set(acl['write']['uci']), expected_uci)
        self.assertNotIn('cgi-io', json.dumps(acl))

        for section in ('read', 'write'):
            for forbidden_uci in ('rpcd', 'dropbear', 'system', 'luci', 'wireless', 'uhttpd', 'acme', 'ttyd'):
                self.assertNotIn(forbidden_uci, acl[section]['uci'])
            ubus = acl[section]['ubus']
            for forbidden_ubus in ('easywrt.addons', 'easywrt.update', 'easywrt.backup', 'easywrt.admins'):
                self.assertNotIn(forbidden_ubus, ubus)

        self.assertEqual(set(acl['read']['ubus']['uci']), {'get', 'changes'})
        self.assertEqual(
            set(acl['write']['ubus']['uci']),
            {'add', 'set', 'delete', 'order', 'rename', 'revert', 'apply', 'confirm'},
        )
        self.assertEqual(set(acl['read']['ubus']['cortex.wan']), {'certs'})
        self.assertEqual(set(acl['write']['ubus']['cortex.wan']), {'mtu_probe'})
        self.assertEqual(
            set(acl['read']['ubus']['luci.ddns']),
            {'get_services_status', 'get_ddns_state', 'get_env'},
        )
        self.assertEqual(set(acl['read']['ubus']['luci.upnp']), {'get_status'})
        self.assertNotIn('file', acl['write'])
        for path, perms in acl['read']['file'].items():
            self.assertTrue(path.startswith('/usr/share/ddns/'), path)
            self.assertTrue(set(perms).issubset({'read', 'list'}))

    def test_system_acl_scoped_to_system_management_and_backups(self):
        acl = load_acl('easywrt-system.json')
        expected_uci = {'system', 'luci'}
        self.assertEqual(set(acl['read']['uci']), expected_uci)
        self.assertEqual(set(acl['write']['uci']), expected_uci)

        for section in ('read', 'write'):
            for forbidden in SECRET_UCI_CONFIGS | {'dhcp', 'firewall'}:
                self.assertNotIn(forbidden, acl[section]['uci'])

        self.assertNotIn('cgi-io', acl['read'])
        self.assertEqual(acl['write']['cgi-io'], {'exec': ['read']})
        self.assertEqual(acl['write']['file'], {'/usr/libexec/easywrt-backup': ['exec']})
        self.assertEqual(set(acl['read']['ubus']['easywrt.update']), {'status'})
        self.assertEqual(set(acl['write']['ubus']['easywrt.update']), {'check', 'install', 'set_auto'})
        self.assertEqual(
            set(acl['read']['ubus']['easywrt.addons']),
            {'inventory', 'mode_review', 'job_status', 'feature_review'},
        )
        self.assertEqual(
            set(acl['write']['ubus']['easywrt.addons']),
            {'mode_apply', 'feature_apply'},
        )
        self.assertEqual(set(acl['write']['ubus']['cortex.isp']), {'set_settings'})
        self.assertEqual(set(acl['read']['ubus']['easywrt.backup']), {'list'})
        self.assertEqual(set(acl['write']['ubus']['easywrt.backup']), {'create', 'download', 'delete'})
        self.assertEqual(
            set(acl['write']['ubus']['uci']),
            {'add', 'set', 'delete', 'order', 'rename', 'revert', 'apply', 'confirm'},
        )

    def test_scoped_writers_can_apply_and_confirm_uci_changes(self):
        writers = {'easywrt-network', 'easywrt-system', 'easywrt-wifi', 'easywrt-vpn', 'luci-app-cortex'}
        for name in writers:
            acl = load_acl(name + '.json')
            with self.subTest(name=name):
                write_uci = acl['write']['ubus']['uci']
                self.assertTrue({'apply', 'confirm'}.issubset(write_uci))
                self.assertTrue({'apply', 'confirm'}.isdisjoint(acl['read']['ubus'].get('uci', [])))
        vpn = load_acl('easywrt-vpn.json')
        self.assertEqual(set(vpn['read']['ubus']['uci']), {'get', 'changes'})
        self.assertEqual(set(vpn['write']['ubus']['uci']),
                         {'add', 'set', 'delete', 'order', 'rename', 'revert', 'apply', 'confirm'})

    def test_self_acl_is_minimal_self_service_only(self):
        acl = load_acl('easywrt-self.json')
        self.assertEqual(acl['read'], {'ubus': {'easywrt.admins': ['whoami']}})
        self.assertEqual(acl['write'], {'ubus': {'easywrt.admins': ['change_my_password']}})
        serialized = json.dumps(acl)
        for forbidden in ('uci', 'cgi-io', 'file'):
            self.assertNotIn(f'"{forbidden}"', serialized)

    def test_activity_and_parental_reads_cover_read_only_pages(self):
        activity = load_acl('easywrt-activity.json')
        self.assertEqual(set(activity['read']['ubus']['easywrt.activity']), {'snapshot', 'uploaded'})
        self.assertEqual(set(activity['write']['ubus']['easywrt.activity']), {'configure'})
        parental = load_acl('easywrt-parental.json')
        self.assertEqual(
            set(parental['read']['ubus']['easywrt.parental']), {'status', 'review'},
        )
        self.assertEqual(set(parental['read']['ubus']['luci-rpc']), {'getDHCPLeases'})
        self.assertEqual(
            set(parental['write']['ubus']['easywrt.parental']),
            {'apply', 'pause', 'resume', 'disable', 'recover'},
        )

    def test_wifi_acl_grants_safe_wireless_status_for_data_helper(self):
        acl = load_acl('easywrt-wifi.json')
        self.assertEqual(set(acl['read']['ubus']['easywrt.wireless']), {'status'})
        self.assertNotIn('write', acl['read'])

    def test_legacy_luci_app_cortex_acl_preserved(self):
        acl = load_acl('luci-app-cortex.json')
        self.assertIn('read', acl)
        self.assertIn('write', acl)
        self.assertEqual(acl['read']['cgi-io'], ['exec'])
        self.assertIn('network', acl['read']['uci'])
        self.assertIn('system', acl['write']['uci'])
        self.assertIn('cortex.live', acl['read']['ubus'])
        self.assertEqual(acl['write']['file'], {'/usr/libexec/easywrt-backup': ['exec']})
        self.assertEqual(set(acl['read']['ubus']['easywrt.wireless']), {'status'})
        self.assertEqual(set(acl['read']['ubus']['easywrt.logs']), {'read', 'events'})

    def test_new_acls_are_owned_by_core_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            subprocess.run(
                [sys.executable, 'packaging/build-pilot.py', '--output', str(out)],
                cwd=ROOT,
                check=True,
                capture_output=True,
            )
            with tarfile.open(out / 'easywrt-core-files.tar.gz') as archive:
                core_files = {m.name for m in archive if m.isfile()}
            for name in NEW_CORE_ACLS + ('luci-app-cortex.json',):
                rel = f'usr/share/rpcd/acl.d/{name}'
                self.assertIn(rel, core_files, f'{rel} must be owned by core')
            for tar_path in out.glob('easywrt-*-files.tar.gz'):
                if tar_path.name == 'easywrt-core-files.tar.gz':
                    continue
                with tarfile.open(tar_path) as archive:
                    names = {m.name for m in archive if m.isfile()}
                for name in NEW_CORE_ACLS:
                    self.assertNotIn(f'usr/share/rpcd/acl.d/{name}', names, tar_path.name)


if __name__ == '__main__':
    unittest.main()
