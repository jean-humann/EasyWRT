import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'overlay/usr/libexec'
SHARE = ROOT / 'overlay/usr/share/easywrt'
BINS = sorted(ROOT.glob('.work/ctest*/ucode'))


@unittest.skipUnless(BINS, 'requires local ucode builds with fs.so')
class HardwareReportTest(unittest.TestCase):
    def parse(self, raw):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'raw'
            path.write_text(raw)
            out = subprocess.check_output([
                str(BINS[-1]), '-L', str(BINS[-1].parent / '*.so'),
                str(LIB / 'easywrt-ap-report.uc'), str(path)
            ])
            return json.loads(out)

    def test_legacy_mesh_signal_requires_a_single_peer(self):
        report = 'EMPTY\nNET\nM mesh0 02:00:00:00:00:05\nHMS mesh0 -65\n'
        self.assertEqual(self.parse(report)['hardware']['mesh'], [
            {'device': 'mesh0', 'peer': '02:00:00:00:00:05', 'signal': -65}])
        multi = self.parse(report + 'M mesh0 02:00:00:00:00:06\n')
        self.assertNotIn('mesh', multi.get('hardware', {}))

    def test_hardware_fields_optional_and_validated(self):
        base = ('S 3600 1000 400 0.10 0.20 0.30 2048 8192 512 4096\n'
                '{"ssid":"Office","channel":6}\n'
                '{"clients":{"aa:bb:cc:dd:ee:ff":{"assoc":true,"signal":-55}}}\n'
                'NET\n'
                'HM Xiaomi Redmi Router AX6000\n'
                'HC ARMv8 Processor rev 4\n'
                'HT 45.5\n'
                'HO 123456789\n'
                'HK 25.12.6 6.6.93\n'
                'HR phy0-ap0 2g 6 20 -95 25 2\n'
                'HR phy1-ap0 5g 36 80 -92 12 0\n'
                'HR bad 9g 999 -1 1 200 -1\n'
                'HMS mesh0 02:00:00:00:00:05 -70\n'
                'HMS mesh0 02:00:00:00:00:06 -67\n'
                'HMS mesh0 02:00:00:00:00:05 -60\n'
                'HMS mesh0 bad -55\n'
                'HMS bad 5\n'
                'HCRC lan1 7\n'
                'HCRC lan1 nope\n')
        out = self.parse(base)
        self.assertEqual(len(out['clients']), 1)
        self.assertEqual(out['hardware'], {
            'model': 'Xiaomi Redmi Router AX6000',
            'cpu': 'ARMv8 Processor rev 4',
            'temperature': 45.5,
            'overlayFree': 123456789,
            'release': '25.12.6',
            'kernel': '6.6.93',
            'radios': [
                {'device': 'phy0-ap0', 'band': '2.4 GHz', 'channel': 6, 'width': 20,
                 'noise': -95, 'busy': 25, 'clients': 2},
                {'device': 'phy1-ap0', 'band': '5 GHz', 'channel': 36, 'width': 80,
                 'noise': -92, 'busy': 12, 'clients': 0}
            ],
            'mesh': [
                {'device': 'mesh0', 'peer': '02:00:00:00:00:05', 'signal': -70},
                {'device': 'mesh0', 'peer': '02:00:00:00:00:06', 'signal': -67}
            ],
            'crc': {'lan1': 7},
            'memoryUsed': 600 * 1024,
            'memoryTotal': 1000 * 1024
        })

    def test_client_band_comes_from_the_live_frequency(self):
        # Channel 5 exists on both 2.4 GHz and 6 GHz.
        for freq, band in [(2432, '2g'), (5180, '5g'), (5975, '6g'), (0, None)]:
            out = self.parse('{"ssid":"Office","freq":%d,"channel":5}\n'
                             '{"clients":{"02:00:00:00:00:01":{"assoc":true}}}\n' % freq)
            self.assertEqual(out['clients'][0].get('band'), band)

    def test_old_reports_and_missing_fields_stay_compatible(self):
        out = self.parse('EMPTY\nNET\nV 25.12.6 ready mediatek/filogic vendor,ap\n')
        self.assertTrue(out['online'])
        self.assertNotIn('hardware', out)
        self.assertEqual(out['version'], '25.12.6')

        out = self.parse('S 3600 1000 400 0.10 0.20 0.30 2048 8192 512 4096\nEMPTY\nNET\n')
        self.assertEqual(out['hardware'], {'memoryUsed': 600 * 1024, 'memoryTotal': 1000 * 1024})

        out = self.parse('EMPTY\nNET\nHT 200\nHR wlan0 2g - - - - -\nHCRC lan1 3\n')
        self.assertEqual(out['hardware'], {'radios': [{'device': 'wlan0', 'band': '2.4 GHz'}],
                                           'crc': {'lan1': 3}})

    def test_snapshot_version_and_mesh_hwmp_uplink(self):
        out = self.parse(
            'EMPTY\nNET\n'
            'V SNAPSHOT readonly qualcommax/ipq807x vendor,ap-mesh\n'
            'HK SNAPSHOT 6.12.30\n'
            'ML mesh0 02:00:00:00:00:10\n'
            'ML mesh0 02:00:00:00:00:10\n'
            'ML mesh0 bad\n'
            'M mesh0 02:00:00:00:00:05\n'
            'M mesh0 02:00:00:00:00:06\n'
            'G br-lan 02:00:00:00:00:01\n'
            'F mesh0\n'
            'MH mesh0 02:00:00:00:00:06\n'
        )
        self.assertEqual(out['version'], 'SNAPSHOT')
        self.assertEqual(out['target'], 'qualcommax/ipq807x')
        self.assertEqual(out['board'], 'vendor,ap-mesh')
        self.assertEqual(out['hardware'], {'release': 'SNAPSHOT', 'kernel': '6.12.30'})
        self.assertEqual(out['mesh_macs'], ['02:00:00:00:00:10'])
        self.assertEqual(out['uplink'], {
            'device': 'mesh0', 'kind': 'mesh',
            'peer': '02:00:00:00:00:06', 'confirmed': True
        })

        # Multi-peer mesh without a matching HWMP next hop must not guess.
        unconfirmed = self.parse(
            'EMPTY\nNET\n'
            'M mesh0 02:00:00:00:00:05\n'
            'M mesh0 02:00:00:00:00:06\n'
            'G br-lan 02:00:00:00:00:01\n'
            'F mesh0\n'
        )
        self.assertNotIn('uplink', unconfirmed)

        # Next hop not in established peers must also be rejected.
        stale_nh = self.parse(
            'EMPTY\nNET\n'
            'M mesh0 02:00:00:00:00:05\n'
            'M mesh0 02:00:00:00:00:06\n'
            'G br-lan 02:00:00:00:00:01\n'
            'F mesh0\n'
            'MH mesh0 02:00:00:00:00:09\n'
        )
        self.assertNotIn('uplink', stale_nh)

    def test_batman_uplink_names_the_next_hop_and_rejects_ambiguity(self):
        base = ('EMPTY\nNET\n'
                'P eth0 1 1000 full 1 2 02:00:00:00:00:cc\n'
                'P eth1 0 - - 0 0 02:00:00:00:00:cd\n'
                'ML phy2-mesh0 02:00:00:00:00:bb\n'
                'G br-lan 02:00:00:00:00:01\n'
                'F bat0\n')
        wireless = 'M phy2-mesh0 02:00:00:00:00:dd\nMH phy2-mesh0 02:00:00:00:00:dd\n'
        mesh = {'device': 'phy2-mesh0', 'kind': 'mesh', 'peer': '02:00:00:00:00:DD', 'confirmed': True}

        out = self.parse(base + wireless + 'BM bat0 phy2-mesh0\n')
        self.assertEqual(out['uplink'], mesh)
        self.assertEqual(out['mesh_macs'], ['02:00:00:00:00:BB'])

        # Missing-iw fallback: batctl-only evidence on an active mesh hardif still resolves the uplink.
        out = self.parse(base + 'MH phy2-mesh0 02:00:00:00:00:dd\nBM bat0 phy2-mesh0 batctl\n')
        self.assertEqual(out['uplink'], mesh)

        out = self.parse(base + 'MH eth0 02:00:00:00:00:dd\nBM bat0 eth0\n')
        self.assertEqual(out['uplink'], {'device': 'eth0', 'kind': 'ethernet', 'peer': '02:00:00:00:00:DD',
                                         'confirmed': True})

        # No route, no next hop, conflicting iw peer, unverified wireless without batctl fallback,
        # unknown/down hardif, contradictory BM, another bridge port or two learned ports: no uplink.
        for report in (
            base,
            base + 'BM bat0 phy2-mesh0\n',
            base + 'MH phy2-mesh0 02:00:00:00:00:dd\nBM bat0 phy2-mesh0\n',
            base + 'M phy2-mesh0 02:00:00:00:00:aa\nMH phy2-mesh0 02:00:00:00:00:dd\nBM bat0 phy2-mesh0\n',
            base + 'M phy2-mesh0 02:00:00:00:00:aa\nMH phy2-mesh0 02:00:00:00:00:dd\nBM bat0 phy2-mesh0 batctl\n',
            base + 'MH eth1 02:00:00:00:00:dd\nBM bat0 eth1\n',
            base + 'MH bogus0 02:00:00:00:00:dd\nBM bat0 bogus0\n',
            base + 'MH bogus0 02:00:00:00:00:dd\nBM bat0 bogus0 batctl\n',
            base + wireless + 'MH eth0 02:00:00:00:00:dd\nBM bat0 phy2-mesh0\nBM bat0 eth0\n',
            base + wireless + 'BM bat1 phy2-mesh0\n',
            base + wireless + 'F eth0\nBM bat0 phy2-mesh0\n',
        ):
            with self.subTest(report=report):
                self.assertNotIn('uplink', self.parse(report))

    def test_enroll_report_script_syntax_and_hardware_collection(self):
        template = (SHARE / 'ap-enroll.sh').read_text()
        start = template.index("tr '\\n' ' ' <<'REPORT'\n") + len("tr '\\n' ' ' <<'REPORT'\n")
        end = template.index('\nREPORT\n', start)
        script = '#!/bin/sh\n' + template[start:end].replace('\n', ' ') + '\n'
        for tag in ['HM $m', 'HC $c', 'HT ', 'HO $o', 'HK $rel $ker',
                    'print "HR"', 'print "HMS"', 'print "ML"', 'HCRC',
                    'brforward', 'mpp dump', 'mpath dump']:
            self.assertIn(tag, script)
        subprocess.run(['sh', '-n'], input=script, text=True, check=True)


class EnrollReportParsingTest(unittest.TestCase):
    def test_survey_dump_ap_clients_mesh_and_managed_uplink(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            net = tmp / 'net'
            for device in ('phy0-ap0', 'phy0-ap1', 'phy0-sta0', 'mesh0'):
                (net / device / 'phy80211').mkdir(parents=True)

            table = {
                ('dev', 'phy0-ap0', 'link'): '',
                ('dev', 'phy0-ap0', 'info'):
                    'Interface phy0-ap0\n\ttype AP\n\twiphy 0\n'
                    '\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n',
                ('dev', 'phy0-ap1', 'info'):
                    'Interface phy0-ap1\n\ttype AP\n\twiphy 0\n\tchannel 6 (2437 MHz), width: 20 MHz\n',
                ('dev', 'phy0-ap1', 'station', 'dump'):
                    'Station 02:00:00:00:00:03 (on phy0-ap1)\n',
                ('dev', 'phy0-ap0', 'survey', 'dump'):
                    'Survey data from phy0-ap0\n'
                    '\tfrequency:\t\t2412 MHz\n'
                    '\tnoise:\t\t-92 dBm\n'
                    '\tchannel active time:\t1000 ms\n'
                    '\tchannel busy time:\t100 ms\n'
                    'Survey data from phy0-ap0\n'
                    '\tfrequency:\t\t2437 MHz [in use]\n'
                    '\tnoise:\t\t-95 dBm\n'
                    '\tchannel active time:\t1000 ms\n'
                    '\tchannel busy time:\t250 ms\n',
                ('dev', 'phy0-ap0', 'station', 'dump'):
                    'Station 02:00:00:00:00:01 (on phy0-ap0)\n'
                    '\tsignal:  \t-55 [-60, -55] dBm\n'
                    'Station 02:00:00:00:00:02 (on phy0-ap0)\n'
                    '\tsignal:  \t-65 dBm\n',
                ('dev', 'phy0-sta0', 'link'):
                    'Connected to 02:aa:bb:cc:dd:ee (on phy0-sta0)\n\tSSID: Upstream\n',
                ('dev', 'phy0-sta0', 'info'):
                    'Interface phy0-sta0\n\ttype managed\n\twiphy 0\n'
                    '\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n',
                ('dev', 'phy0-sta0', 'survey', 'dump'):
                    'Survey data from phy0-sta0\n'
                    '\tfrequency:\t\t2437 MHz [in use]\n'
                    '\tnoise:\t\t-90 dBm\n'
                    '\tchannel active time:\t1000 ms\n'
                    '\tchannel busy time:\t100 ms\n',
                ('dev', 'phy0-sta0', 'station', 'dump'):
                    'Station 02:aa:bb:cc:dd:ee (on phy0-sta0)\n'
                    '\tsignal:  \t-50 dBm\n',
                ('dev', 'mesh0', 'link'): '',
                ('dev', 'mesh0', 'info'):
                    'Interface mesh0\n\taddr 02:00:00:00:00:10\n\ttype mesh point\n'
                    '\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n',
                ('dev', 'mesh0', 'survey', 'dump'):
                    'Survey data from mesh0\n'
                    '\tfrequency:\t\t5180 MHz [in use]\n'
                    '\tnoise:\t\t-98 dBm\n'
                    '\tchannel active time:\t2000 ms\n'
                    '\tchannel busy time:\t300 ms\n',
                ('dev', 'mesh0', 'station', 'dump'):
                    'Station 02:00:00:00:00:05 (on mesh0)\n'
                    '\tsignal:  \t-60 dBm\n\tmesh plink:\tESTAB\n'
                    'Station 02:00:00:00:00:06 (on mesh0)\n'
                    '\tsignal:  \t-55 dBm\n\tmesh plink:\tESTAB\n'
                    'Station 02:00:00:00:00:07 (on mesh0)\n'
                    '\tsignal:  \t-70 dBm\n',
            }

            bin_dir = tmp / 'bin'
            bin_dir.mkdir()
            iw = bin_dir / 'iw'
            iw.write_text(
                '#!' + sys.executable + '\n'
                'import sys\n'
                'TABLE = ' + repr(table) + '\n'
                'key = tuple(sys.argv[1:])\n'
                'if key in TABLE:\n'
                '    sys.stdout.write(TABLE[key])\n'
                'else:\n'
                '    sys.exit(1)\n')
            iw.chmod(0o755)

            template = (SHARE / 'ap-enroll.sh').read_text()
            start = template.index("tr '\\n' ' ' <<'REPORT'\n") + len("tr '\\n' ' ' <<'REPORT'\n")
            end = template.index('\nREPORT\n', start)
            script = '#!/bin/sh\n' + template[start:end].replace('\n', ' ') + '\n'
            script = (script.replace('/bin/ubus', 'true')
                      .replace('/sys/class/net', str(net))
                      .replace('/etc/openwrt_release', str(tmp / 'missing-release'))
                      .replace('/tmp/sysinfo/model', str(tmp / 'missing-model'))
                      .replace('/tmp/sysinfo/board_name', str(tmp / 'missing-board'))
                      .replace('ip -4 route show default', 'true'))
            path = tmp / 'report.sh'
            path.write_text(script)
            env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
            result = subprocess.run(['sh', str(path)], capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)

            lines = result.stdout.splitlines()
            hr = {}
            for line in lines:
                fields = line.split()
                if fields and fields[0] == 'HR':
                    hr[fields[1]] = fields
            self.assertEqual(set(hr), {'phy0', 'mesh0'})
            self.assertEqual(hr['phy0'], ['HR', 'phy0', '2g', '6', '20', '-95', '25', '3'])
            self.assertEqual(hr['mesh0'], ['HR', 'mesh0', '5g', '36', '80', '-98', '15', '-'])
            self.assertIn('W phy0-sta0 02:aa:bb:cc:dd:ee', lines)
            self.assertIn('ML mesh0 02:00:00:00:00:10', lines)
            self.assertIn('M mesh0 02:00:00:00:00:05', lines)
            self.assertIn('M mesh0 02:00:00:00:00:06', lines)
            self.assertNotIn('M mesh0 02:00:00:00:00:07', lines)
            self.assertIn('HMS mesh0 02:00:00:00:00:05 -60', lines)
            self.assertIn('HMS mesh0 02:00:00:00:00:06 -55', lines)
            self.assertNotIn('HMS mesh0 02:00:00:00:00:07', lines)

    def test_temperature_loop_skips_invalid_and_out_of_range_sensors(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            thermal = tmp / 'thermal'
            (thermal / 'thermal_zone0').mkdir(parents=True)
            (thermal / 'thermal_zone0/temp').write_text('200000\n')
            (thermal / 'thermal_zone1').mkdir(parents=True)
            (thermal / 'thermal_zone1/temp').write_text('not-a-number\n')
            hwmon = tmp / 'hwmon'
            (hwmon / 'hwmon0').mkdir(parents=True)
            (hwmon / 'hwmon0/temp1_input').write_text('52000\n')

            template = (SHARE / 'ap-enroll.sh').read_text()
            start = template.index("tr '\\n' ' ' <<'REPORT'\n") + len("tr '\\n' ' ' <<'REPORT'\n")
            end = template.index('\nREPORT\n', start)
            script = '#!/bin/sh\n' + template[start:end].replace('\n', ' ') + '\n'
            script = (script.replace('/bin/ubus', 'true')
                      .replace('/sys/class/thermal', str(thermal))
                      .replace('/sys/class/hwmon', str(hwmon))
                      .replace('/sys/class/net', str(tmp / 'net'))
                      .replace('/etc/openwrt_release', str(tmp / 'missing-release'))
                      .replace('/tmp/sysinfo/model', str(tmp / 'missing-model'))
                      .replace('/tmp/sysinfo/board_name', str(tmp / 'missing-board'))
                      .replace('ip -4 route show default', 'true'))
            path = tmp / 'report.sh'
            path.write_text(script)
            result = subprocess.run(['sh', str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('HT 52.0', result.stdout.splitlines())

            (hwmon / 'hwmon0/temp1_input').write_text('200000\n')
            result = subprocess.run(['sh', str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(any(line.startswith('HT ') for line in result.stdout.splitlines()))

    def test_ap_report_edge_cases_keep_records_and_omit_unknowns(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            net = tmp / 'net'
            for device in ('phy0-ap0', 'phy1-ap0', 'phy2-ap0'):
                (net / device / 'phy80211').mkdir(parents=True)

            table = {
                ('dev', 'phy0-ap0', 'link'): '',
                ('dev', 'phy0-ap0', 'info'):
                    'Interface phy0-ap0\n\ttype AP\n'
                    '\tchannel 36 (5180 MHz), width: 80+80 MHz, center1: 5210 MHz\n',
                ('dev', 'phy0-ap0', 'survey', 'dump'):
                    'Survey data from phy0-ap0\n'
                    '\tfrequency:\t\t5180 MHz [in use]\n'
                    '\tnoise:\t\t-92 dBm\n'
                    '\tchannel active time:\t1000 ms\n',
                ('dev', 'phy0-ap0', 'station', 'dump'): '',
                ('dev', 'phy1-ap0', 'link'): '',
                ('dev', 'phy1-ap0', 'info'):
                    'Interface phy1-ap0\n\ttype AP\n'
                    '\tchannel 6 (2437 MHz)\n'
                    '\twidth: 160 MHz\n',
                ('dev', 'phy1-ap0', 'survey', 'dump'):
                    'Survey data from phy1-ap0\n'
                    '\tfrequency:\t\t2437 MHz [in use]\n'
                    '\tnoise:\t\t-95 dBm\n'
                    '\tchannel active time:\t1000 ms\n'
                    '\tchannel busy time:\t250 ms\n',
                ('dev', 'phy2-ap0', 'link'): '',
                ('dev', 'phy2-ap0', 'info'):
                    'Interface phy2-ap0\n\ttype AP\n\tchannel 6\n',
                ('dev', 'phy2-ap0', 'survey', 'dump'):
                    'Survey data from phy2-ap0\n'
                    '\tnoise:\t\t-90 dBm\n'
                    '\tchannel active time:\t1000 ms\n'
                    '\tchannel busy time:\t100 ms\n'
                    'Survey data from phy2-ap0\n'
                    '\tnoise:\t\t-91 dBm\n'
                    '\tchannel active time:\t1000 ms\n'
                    '\tchannel busy time:\t200 ms\n',
                ('dev', 'phy2-ap0', 'station', 'dump'): '',
            }

            bin_dir = tmp / 'bin'
            bin_dir.mkdir()
            iw = bin_dir / 'iw'
            iw.write_text(
                '#!' + sys.executable + '\n'
                'import sys\n'
                'TABLE = ' + repr(table) + '\n'
                'key = tuple(sys.argv[1:])\n'
                'if key in TABLE:\n'
                '    sys.stdout.write(TABLE[key])\n'
                'else:\n'
                '    sys.exit(1)\n')
            iw.chmod(0o755)

            template = (SHARE / 'ap-enroll.sh').read_text()
            self.assertIn('df -Pk / /tmp', template)
            self.assertIn('df -Pk /overlay', template)
            start = template.index("tr '\\n' ' ' <<'REPORT'\n") + len("tr '\\n' ' ' <<'REPORT'\n")
            end = template.index('\nREPORT\n', start)
            script = '#!/bin/sh\n' + template[start:end].replace('\n', ' ') + '\n'
            script = (script.replace('/bin/ubus', 'true')
                      .replace('/sys/class/net', str(net))
                      .replace('/etc/openwrt_release', str(tmp / 'missing-release'))
                      .replace('/tmp/sysinfo/model', str(tmp / 'missing-model'))
                      .replace('/tmp/sysinfo/board_name', str(tmp / 'missing-board'))
                      .replace('ip -4 route show default', 'true'))
            path = tmp / 'report.sh'
            path.write_text(script)
            env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
            result = subprocess.run(['sh', str(path)], capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)

            hr = {}
            for line in result.stdout.splitlines():
                fields = line.split()
                if fields and fields[0] == 'HR':
                    hr[fields[1]] = fields
            self.assertEqual(hr['phy0-ap0'], ['HR', 'phy0-ap0', '5g', '36', '-', '-92', '-', '0'])
            self.assertEqual(hr['phy1-ap0'], ['HR', 'phy1-ap0', '2g', '6', '160', '-95', '25', '-'])
            self.assertEqual(hr['phy2-ap0'], ['HR', 'phy2-ap0', '-', '6', '-', '-', '-', '0'])

    def test_brforward_omits_local_and_zero_age_entries(self):
        script = (SHARE / 'ap-enroll.sh').read_text().split("f=$(ucode -e '")[1].split("' \"$b\"")[0]
        with tempfile.TemporaryDirectory() as folder:
            bridge = Path(folder) / 'br-lan'
            records = bytearray()
            for port, local, age in [(1, 0, 0), (2, 1, 1), (3, 0, 256)]:
                entry = bridge / 'brif' / f'lan{port}'
                entry.mkdir(parents=True)
                (entry / 'port_no').write_text(hex(port))
                records.extend(bytes.fromhex('020000000001') + bytes([port, local]) +
                               age.to_bytes(4, 'little') + bytes(4))
            (bridge / 'brforward').write_bytes(records)
            out = subprocess.check_output([str(BINS[-1]), '-L', str(BINS[-1].parent / '*.so'),
                '-e', script.replace('/sys/class/net', folder), 'br-lan', '02:00:00:00:00:01'])
            self.assertEqual(out, b'lan3\n')

    def test_mesh_hwmp_mpp_to_mpath_next_hop_collection(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            net = tmp / 'net'
            (net / 'mesh0' / 'phy80211').mkdir(parents=True)
            (tmp / 'arp').write_text('192.168.1.1 0x1 0x2 02:00:00:00:00:01 * br-lan\n')

            bin_dir = tmp / 'bin'
            bin_dir.mkdir()
            ip = bin_dir / 'ip'
            ip.write_text('#!/bin/sh\necho default via 192.168.1.1 dev br-lan\n')
            ip.chmod(0o755)
            bridge = bin_dir / 'bridge'
            bridge.write_text('#!/bin/sh\necho 02:00:00:00:00:01 dev mesh0 master br-lan\n')
            bridge.chmod(0o755)

            table = {
                ('dev', 'mesh0', 'link'): '',
                ('dev', 'mesh0', 'info'):
                    'Interface mesh0\n\taddr 02:00:00:00:00:10\n\ttype mesh point\n'
                    '\tchannel 149 (5745 MHz), width: 40 MHz\n',
                ('dev', 'mesh0', 'survey', 'dump'): '',
                ('dev', 'mesh0', 'station', 'dump'):
                    'Station 02:00:00:00:00:05 (on mesh0)\n\tsignal: -68 dBm\n\tmesh plink: ESTAB\n'
                    'Station 02:00:00:00:00:06 (on mesh0)\n\tsignal: -54 dBm\n\tmesh plink: ESTAB\n',
                ('dev', 'mesh0', 'mpp', 'dump'):
                    'DEST ADDR         PROXY ADDR\n'
                    '02:00:00:00:00:01 02:00:00:00:00:05\n',
                ('dev', 'mesh0', 'mpath', 'dump'):
                    'DEST ADDR         NEXT HOP          IFACE SN METRIC QLEN EXPTIME DTIM DRET FLAGS\n'
                    '02:00:00:00:00:05 02:00:00:00:00:06 mesh0 1 10 0 100 0 0 0x11\n',
            }
            iw = bin_dir / 'iw'
            iw.write_text(
                '#!' + sys.executable + '\n'
                'import sys\n'
                'TABLE = ' + repr(table) + '\n'
                'key = tuple(sys.argv[1:])\n'
                'if key in TABLE:\n'
                '    sys.stdout.write(TABLE[key])\n'
                'else:\n'
                '    sys.exit(1)\n')
            iw.chmod(0o755)

            template = (SHARE / 'ap-enroll.sh').read_text()
            start = template.index("tr '\\n' ' ' <<'REPORT'\n") + len("tr '\\n' ' ' <<'REPORT'\n")
            end = template.index('\nREPORT\n', start)
            script = '#!/bin/sh\n' + template[start:end].replace('\n', ' ') + '\n'
            script = (script.replace('/bin/ubus', 'true')
                      .replace('/sys/class/net', str(net))
                      .replace('/proc/net/arp', str(tmp / 'arp'))
                      .replace('/etc/openwrt_release', str(tmp / 'missing-release'))
                      .replace('/tmp/sysinfo/model', str(tmp / 'missing-model'))
                      .replace('/tmp/sysinfo/board_name', str(tmp / 'missing-board')))
            path = tmp / 'report.sh'
            path.write_text(script)
            env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
            result = subprocess.run(['sh', str(path)], capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)

            lines = result.stdout.splitlines()
            self.assertIn('ML mesh0 02:00:00:00:00:10', lines)
            self.assertIn('G br-lan 02:00:00:00:00:01', lines)
            self.assertIn('F mesh0', lines)
            self.assertIn('MH mesh0 02:00:00:00:00:06', lines)

            iw.write_text(iw.read_text().replace('0x11', '0x10'))
            inactive = subprocess.check_output(['sh', str(path)], text=True, env=env)
            self.assertNotIn('MH mesh0', inactive)

    def test_batman_next_hop_collection(self):
        gateway, via, hop = '02:00:00:00:00:01', '02:00:00:00:00:aa', '02:00:00:00:00:dd'
        via11, hop11 = '02:00:00:00:00:11', '02:00:00:00:00:22'
        tg_untagged = (
            '[B.A.T.M.A.N. adv 2026.4-openwrt-1, MainIF/MAC: phy2-mesh0/02:00:00:00:00:bb (bat0/02:00:00:00:00:cc BATMAN_V)]\n'
            '   Client             VID Flags Last ttvn     Via        ttvn  (CRC       )\n'
            ' * 02:00:00:00:00:02   -1 [....] (157) 02:00:00:00:00:ee (167) (0xf241fa3e)\n'
            f' * {gateway}   11 [....] (  5) {via11} (167) (0xf241fa3e)\n'
            f' + {gateway}   -1 [....] (  2) 02:00:00:00:00:ee (  3) (0xf241fa3e)\n'
            f' * {gateway}   -1 [....] (  7) {via} (167) (0xf241fa3e)\n')
        tg_vlans = (
            '[B.A.T.M.A.N. adv 2026.4-openwrt-1, MainIF/MAC: phy2-mesh0/02:00:00:00:00:bb (bat0/02:00:00:00:00:cc BATMAN_V)]\n'
            '   Client             VID Flags Last ttvn     Via        ttvn  (CRC       )\n'
            f' * {gateway}   11 [....] (  5) {via11} (167) (0xf241fa3e)\n'
            f' * {gateway}   12 [....] (  7) {via} (167) (0xf241fa3e)\n')

        def originators(algo, metric, device):
            return (f'[B.A.T.M.A.N. adv 2026.4-openwrt-1, MainIF/MAC: phy2-mesh0/02:00:00:00:00:bb (bat0/02:00:00:00:00:cc {algo})]\n'
                    '   Originator        last-seen ( throughput)  Nexthop           [outgoingIF]\n'
                    f' * {via11}    0.120s (      999.0)  {hop11} [phy2-mesh0]\n'
                    f'   {via}    0.540s (        1.0)  {via} [phy2-mesh0]\n'
                    f' * {via}    0.540s ({metric:>11})  {hop} [{device:>10}]\n')

        def report(port, tables, batctl=True, fail_cmd=None, iw_script='exit 1'):
            with tempfile.TemporaryDirectory() as folder:
                tmp = Path(folder)
                net = tmp / 'net'
                for device, mac in (('phy2-mesh0', '02:00:00:00:00:bb'), ('eth0', '02:00:00:00:00:cc'), ('bat0', '02:00:00:00:00:cc')):
                    (net / device).mkdir(parents=True)
                    (net / device / 'address').write_text(mac + '\n')
                    (net / device / 'type').write_text('1\n')
                (net / 'phy2-mesh0/phy80211').mkdir()
                # Match real Linux/OpenWrt 25.12 sysfs: bat0 uevent has no DEVTYPE=batadv.
                (net / 'bat0/uevent').write_text('INTERFACE=bat0\nIFINDEX=9\n')
                (tmp / 'arp').write_text(f'192.168.1.1 0x1 0x2 {gateway} * br-lan\n')
                bin_dir = tmp / 'bin'
                bin_dir.mkdir()
                scripts = {
                    'ip': 'echo default via 192.168.1.1 dev br-lan',
                    'bridge': f'echo {gateway} dev {port} master br-lan',
                }
                if iw_script is not None:
                    scripts['iw'] = iw_script
                if batctl:
                    for name, text in tables.items():
                        (tmp / name).write_text(text)
                    fail_snippet = f'[ "$3" = "{fail_cmd}" ] && rc=1\n' if fail_cmd else ''
                    scripts['batctl'] = (
                        'rc=0\n'
                        '[ "$1 $2" = "meshif bat0" ] || exit 1\n'
                        'if [ "$3" = "if" ]; then [ $# = 3 ] || exit 1\n'
                        'elif [ "$3" = "tg" ] || [ "$3" = "o" ]; then [ "$4" = "-n" ] || exit 1\n'
                        'else exit 1; fi\n'
                        f'{fail_snippet}'
                        f'cat "{tmp}/$3"\n'
                        'exit $rc'
                    )
                for name, body in scripts.items():
                    (bin_dir / name).write_text(f'#!/bin/sh\n{body}\n')
                    (bin_dir / name).chmod(0o755)
                template = (SHARE / 'ap-enroll.sh').read_text()
                start = template.index("tr '\\n' ' ' <<'REPORT'\n") + len("tr '\\n' ' ' <<'REPORT'\n")
                end = template.index('\nREPORT\n', start)
                script = (template[start:end].replace('\n', ' ').replace('/bin/ubus', 'true')
                          .replace('/sys/class/net', str(net))
                          .replace('/proc/net/arp', str(tmp / 'arp'))
                          .replace('/etc/openwrt_release', str(tmp / 'missing-release'))
                          .replace('/tmp/sysinfo/model', str(tmp / 'missing-model'))
                          .replace('/tmp/sysinfo/board_name', str(tmp / 'missing-board')))
                (tmp / 'report.sh').write_text(script + '\n')
                env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
                result = subprocess.run(['sh', str(tmp / 'report.sh')], capture_output=True, text=True, env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.splitlines()

        def tables(algo, metric, device, tg=tg_untagged):
            return {'if': 'phy2-mesh0: active\neth0: active\nphy1-mesh0: inactive\n', 'tg': tg,
                    'o': originators(algo, metric, device)}

        # Untagged bat0 ignores VLAN 11, picks -1, and marks batctl-only evidence when iw is unavailable.
        lines = report('bat0', tables('BATMAN_V', '519.2', 'phy2-mesh0'))
        self.assertEqual([x for x in lines if x.split()[0] in ('F', 'ML', 'M', 'MH', 'BM')], [
            'ML phy2-mesh0 02:00:00:00:00:bb', 'F bat0',
            f'MH phy2-mesh0 {hop}', 'BM bat0 phy2-mesh0 batctl'])

        # When iw reports peer A and batctl selects B, do not synthesize M or batctl fallback;
        # parsing the collected report must leave the conflicting uplink unconfirmed.
        peer_a = '02:00:00:00:00:aa'
        iw_peer_a = (
            'if [ "$1 $2 $3 $4" = "dev phy2-mesh0 station dump" ]; then\n'
            f'  printf "Station {peer_a} (on phy2-mesh0)\\n\\tsignal:\\t-58 dBm\\n\\tmesh plink:\\tESTAB\\n"\n'
            '  exit 0\n'
            'fi\n'
            'exit 0'
        )
        conflict_lines = report('bat0', tables('BATMAN_V', '519.2', 'phy2-mesh0'), iw_script=iw_peer_a)
        self.assertEqual([x for x in conflict_lines if x.split()[0] in ('F', 'M', 'MH', 'BM')], [
            f'M phy2-mesh0 {peer_a}', 'F bat0', f'MH phy2-mesh0 {hop}', 'BM bat0 phy2-mesh0'])
        if BINS:
            raw_conflict = 'EMPTY\nNET\n' + '\n'.join(conflict_lines) + '\n'
            with tempfile.TemporaryDirectory() as folder:
                p = Path(folder) / 'raw'
                p.write_text(raw_conflict)
                parsed = json.loads(subprocess.check_output([
                    str(BINS[-1]), '-L', str(BINS[-1].parent / '*.so'),
                    str(LIB / 'easywrt-ap-report.uc'), str(p)]))
            self.assertNotIn('uplink', parsed)

        # When iw reports the same peer as batctl, parsing confirms the mesh uplink.
        iw_match = iw_peer_a.replace(peer_a, hop)
        match_lines = report('bat0', tables('BATMAN_V', '519.2', 'phy2-mesh0'), iw_script=iw_match)
        self.assertEqual([x for x in match_lines if x.split()[0] in ('F', 'M', 'MH', 'BM')], [
            f'M phy2-mesh0 {hop}', 'F bat0', f'MH phy2-mesh0 {hop}', 'BM bat0 phy2-mesh0'])

        # When iw succeeds with no established mesh peers, a phy80211 dir alone must not confirm.
        no_estab_lines = report('bat0', tables('BATMAN_V', '519.2', 'phy2-mesh0'), iw_script='exit 0')
        self.assertEqual([x for x in no_estab_lines if x.split()[0] in ('F', 'M', 'MH', 'BM')], [
            'F bat0', f'MH phy2-mesh0 {hop}', 'BM bat0 phy2-mesh0'])

        # VLAN subinterface matches its own VID (12) instead of picking VLAN 11, and rejects missing VID.
        lines = report('bat0.12', tables('BATMAN_V', '519.2', 'phy2-mesh0', tg=tg_vlans))
        self.assertEqual([x for x in lines if x.split()[0] in ('F', 'M', 'MH', 'BM')], [
            'F bat0.12', f'MH phy2-mesh0 {hop}', 'BM bat0.12 phy2-mesh0 batctl'])
        lines = report('bat0.13', tables('BATMAN_V', '519.2', 'phy2-mesh0', tg=tg_vlans))
        self.assertEqual([x for x in lines if x.split()[0] in ('F', 'M', 'MH', 'BM')], ['F bat0.13'])

        # BATMAN_IV and wired hardif (no M line and no batctl wireless fallback for wired hardif).
        lines = report('bat0', tables('BATMAN_IV', '231', 'phy2-mesh0'))
        self.assertIn('BM bat0 phy2-mesh0 batctl', lines)
        lines = report('bat0', tables('BATMAN_V', '1000.0', 'eth0'))
        self.assertIn(f'MH eth0 {hop}', lines)
        self.assertIn('BM bat0 eth0', lines)
        self.assertFalse([x for x in lines if x.startswith('M ')])

        # Non-zero batctl exit status, no batctl, or empty tg must not emit a route.
        for lines in (
            report('bat0', tables('BATMAN_V', '519.2', 'phy2-mesh0'), fail_cmd='tg'),
            report('bat0', tables('BATMAN_V', '519.2', 'phy2-mesh0'), fail_cmd='o'),
            report('bat0', {}, batctl=False),
            report('bat0', {**tables('BATMAN_V', '1.0', 'eth0'), 'tg': ''}),
        ):
            self.assertIn('F bat0', lines)
            self.assertFalse([x for x in lines if x.split()[0] in ('M', 'MH', 'BM')])


if __name__ == '__main__':
    unittest.main()
