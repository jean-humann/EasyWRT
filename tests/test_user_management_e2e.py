"""End-to-end verification for User Management add-ons (#91).

Covers:
  1. Cross-module packaging, zero file overlap, and strict-optional guarantee
     for easywrt-addon-admins and easywrt-addon-members.
  2. Co-installation, upgrade-recovery, and clean removal lifecycle of both
     packaging/pilot/admins-hook.sh and packaging/pilot/members-hook.sh.
  3. End-to-end cross-module RBAC matrix (Administrator vs Network Admin vs
     Viewer) evaluated from real cortex/admins.uc ROLE_ACLS + real rpcd ACLs.
  4. Combined timeline audit parsing for interleaved easywrt-admins and
     easywrt-members syslog entries with zero secret leakage.
"""
import calendar
import gzip
import hashlib
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'overlay'
ACL_DIR = OVERLAY / 'usr/share/rpcd/acl.d'
MENU_DIR = OVERLAY / 'usr/share/luci/menu.d'
CORTEX_DIR = OVERLAY / 'usr/share/ucode/cortex'
PILOT_DIR = ROOT / 'packaging/pilot'
ADMINS_HOOK = PILOT_DIR / 'admins-hook.sh'
MEMBERS_HOOK = PILOT_DIR / 'members-hook.sh'
HOOK_LIB = PILOT_DIR / 'hook-lib.sh'


def discover_ucode_builds():
    found = []
    seen = set()
    env_bin = os.environ.get('UCODE_BIN')
    if env_bin:
        p = Path(env_bin)
        if p.is_file() and (p.parent / 'fs.so').exists():
            rp = p.resolve()
            seen.add(rp)
            found.append(p)
    for pattern in ('.work/ctest*/ucode', '.work/ucode-src/build/ucode'):
        for p in sorted(ROOT.glob(pattern)):
            if p.is_file() and (p.parent / 'fs.so').exists():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(p)
    sys_ucode = shutil.which('ucode')
    if sys_ucode:
        p = Path(sys_ucode)
        if p.is_file() and (p.parent / 'fs.so').exists():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
    return found


BUILDS = discover_ucode_builds()


def load_py_module(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tar_member_files(tar_path):
    with tarfile.open(tar_path, 'r:gz') as tar:
        return {
            m.name.lstrip('./')
            for m in tar.getmembers()
            if m.isfile()
        }


def read_ipk_contents(ipk_path):
    """Extract control metadata, conffiles, scripts, and data file list from an IPK."""
    with tarfile.open(ipk_path, 'r:gz') as outer:
        control_bytes = outer.extractfile('./control.tar.gz').read()
        data_bytes = outer.extractfile('./data.tar.gz').read()

    meta = {}
    with tarfile.open(fileobj=BytesIO(control_bytes), mode='r:gz') as ctl:
        for m in ctl.getmembers():
            if m.isfile():
                meta[m.name.lstrip('./')] = ctl.extractfile(m).read()

    data_files = set()
    with tarfile.open(fileobj=BytesIO(data_bytes), mode='r:gz') as dat:
        for m in dat.getmembers():
            if m.isfile():
                data_files.add(m.name.lstrip('./'))

    return meta, data_files


def run_ucode_script(binary, script_text, lib_dirs, env=None):
    """Run a temporary ucode script, always passing '--' before the script path."""
    with tempfile.NamedTemporaryFile('w', suffix='.uc', delete=False) as tf:
        tf.write(script_text)
        script_path = Path(tf.name)
    try:
        cmd = [str(binary), '-L', str(binary.parent / '*.so')]
        for d in lib_dirs:
            cmd.extend(['-L', str(d)])
        cmd.extend(['--', str(script_path)])
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f'ucode exited {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}'
            )
        return proc.stdout
    finally:
        script_path.unlink(missing_ok=True)


def ts(y, mo, d, h=0, mi=0, s=0):
    return calendar.timegm((y, mo, d, h, mi, s))


class CrossModulePackagingTest(unittest.TestCase):
    """Area 1: Cross-module packaging, zero overlap, and strict-optional guarantees."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls._tmp.name)
        cls.version = subprocess.check_output(
            ['sh', str(ROOT / 'install.sh'), '--version'],
            text=True,
        ).strip()
        proc = subprocess.run(
            [sys.executable, str(ROOT / 'packaging/build-pilot.py'), '--output', str(cls.out)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            cls._tmp.cleanup()
            raise AssertionError(f'build-pilot.py failed:\n{proc.stdout}\n{proc.stderr}')

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_both_addons_registered_across_all_packaging_and_updater_manifests(self):
        build_pilot = load_py_module(ROOT / 'packaging/build-pilot.py', 'build_pilot_e2e')
        self.assertEqual(build_pilot.ADMINS_NAME, 'easywrt-addon-admins')
        self.assertEqual(build_pilot.MEMBERS_NAME, 'easywrt-addon-members')
        self.assertTrue(build_pilot.ADMINS)
        self.assertTrue(build_pilot.MEMBERS)
        self.assertTrue(build_pilot.ADMINS_HOOK.is_file())
        self.assertTrue(build_pilot.MEMBERS_HOOK.is_file())

        release_update = load_py_module(ROOT / 'packaging/release-update.py', 'release_update_e2e')
        self.assertEqual(
            release_update.SPLIT_MODULES['admins'],
            ('easywrt-addon-admins', ['luci-theme-easywrt']),
        )
        self.assertEqual(
            release_update.SPLIT_MODULES['members'],
            ('easywrt-addon-members', ['luci-theme-easywrt']),
        )
        self.assertIn('admins', release_update.R28_MODULES)
        self.assertIn('members', release_update.R28_MODULES)

        addons_uc = (OVERLAY / 'usr/share/rpcd/ucode/easywrt-addons.uc').read_text()
        for token in ("'admins'", "'easywrt-addon-admins'", "'members'", "'easywrt-addon-members'"):
            self.assertIn(token, addons_uc, f'Missing {token} in easywrt-addons.uc')

        update_uc = (CORTEX_DIR / 'update.uc').read_text()
        self.assertIn("{ id: 'admins', pkg: 'easywrt-addon-admins', depends: [] }", update_uc)
        self.assertIn("{ id: 'members', pkg: 'easywrt-addon-members', depends: [] }", update_uc)

        stage_sh = (PILOT_DIR / 'stage-install.sh').read_text()
        for token in (
            'easywrt-addon-admins',
            'easywrt-addon-members',
            'admins) echo easywrt-addon-admins ;;',
            'members) echo easywrt-addon-members ;;',
        ):
            self.assertIn(token, stage_sh, f'Missing {token} in stage-install.sh')

    def test_zero_overlapping_files_between_core_admins_and_members_packages(self):
        core_tar = self.out / 'easywrt-core-files.tar.gz'
        admins_tar = self.out / 'easywrt-addon-admins-files.tar.gz'
        members_tar = self.out / 'easywrt-addon-members-files.tar.gz'
        for p in (core_tar, admins_tar, members_tar):
            self.assertTrue(p.is_file(), f'Expected pilot tarball missing: {p.name}')

        core_files = tar_member_files(core_tar)
        admins_files = tar_member_files(admins_tar)
        members_files = tar_member_files(members_tar)

        self.assertEqual(core_files & admins_files, set(), 'Core and Admins packages overlap')
        self.assertEqual(core_files & members_files, set(), 'Core and Members packages overlap')
        self.assertEqual(admins_files & members_files, set(), 'Admins and Members packages overlap')

        # Verify built IPK archives match tarballs, preserve conffiles, and ship lifecycle scripts.
        v = self.version
        core_ipk = self.out / f'luci-theme-easywrt_{v}_all.ipk'
        admins_ipk = self.out / f'easywrt-addon-admins_{v}_all.ipk'
        members_ipk = self.out / f'easywrt-addon-members_{v}_all.ipk'
        for p in (core_ipk, admins_ipk, members_ipk):
            self.assertTrue(p.is_file(), f'Expected IPK missing: {p.name}')

        _, core_ipk_files = read_ipk_contents(core_ipk)
        admins_meta, admins_ipk_files = read_ipk_contents(admins_ipk)
        members_meta, members_ipk_files = read_ipk_contents(members_ipk)

        self.assertEqual(core_ipk_files, core_files)
        self.assertEqual(admins_ipk_files, admins_files)
        self.assertEqual(members_ipk_files, members_files)
        self.assertEqual(core_ipk_files & admins_ipk_files, set())
        self.assertEqual(core_ipk_files & members_ipk_files, set())
        self.assertEqual(admins_ipk_files & members_ipk_files, set())

        # Both add-ons must declare their UCI configs in conffiles for upgrade recovery.
        self.assertEqual(admins_meta['conffiles'].decode().strip(), '/etc/config/easywrt-admins')
        self.assertEqual(members_meta['conffiles'].decode().strip(), '/etc/config/easywrt-members')
        for script_name in ('postinst', 'prerm', 'postrm'):
            self.assertIn(script_name, admins_meta)
            self.assertIn(script_name, members_meta)

        # Signed catalog (when built) must list both add-ons with matching SHA-256 digests.
        catalog_tar = self.out / 'easywrt-pilot-catalog-files.tar.gz'
        if catalog_tar.is_file():
            with tarfile.open(catalog_tar, 'r:gz') as tar:
                catalog = json.loads(tar.extractfile('etc/easywrt/addons-catalog.json').read())
            for key, pkg_name, ipk_path in (
                ('admins', 'easywrt-addon-admins', admins_ipk),
                ('members', 'easywrt-addon-members', members_ipk),
            ):
                entry = catalog['packages'][key]
                self.assertEqual(entry['package'], pkg_name)
                self.assertEqual(entry['depends'], ['luci-theme-easywrt'])
                self.assertEqual(
                    entry['ipk']['sha256'],
                    hashlib.sha256(ipk_path.read_bytes()).hexdigest(),
                )

    def test_both_addons_are_strictly_optional_not_in_default_install(self):
        core_files = tar_member_files(self.out / 'easywrt-core-files.tar.gz')
        for forbidden in (
            'etc/config/easywrt-admins',
            'usr/share/luci/menu.d/easywrt-admins.json',
            'usr/share/rpcd/acl.d/easywrt-admins.json',
            'usr/share/rpcd/ucode/easywrt-admins.uc',
            'usr/share/ucode/cortex/admins.uc',
            'www/luci-static/resources/view/cortex/admins.js',
            'etc/config/easywrt-members',
            'etc/init.d/easywrt-members',
            'usr/sbin/easywrt-members',
            'usr/share/nftables.d/table-post/20-easywrt-members.nft',
            'usr/share/rpcd/acl.d/easywrt-members.json',
            'usr/share/rpcd/ucode/easywrt-members.uc',
            'usr/share/ucode/cortex/members.uc',
            'usr/share/ucode/cortex/members_adguard.uc',
            'www/luci-static/resources/cortex/members.js',
        ):
            self.assertNotIn(forbidden, core_files)

        # install.sh default plugin_ids must not auto-install admins or members.
        install_sh = (ROOT / 'install.sh').read_text()
        plugin_line = next(
            line for line in install_sh.splitlines() if line.startswith("plugin_ids='")
        )
        default_plugins = plugin_line.split("'", 2)[1].split()
        self.assertNotIn('admins', default_plugins)
        self.assertNotIn('members', default_plugins)

        # Core menu must not register admin/admins or members routes.
        for core_menu_name in ('easywrt.json', 'easywrt-manage.json'):
            core_menu = json.loads((MENU_DIR / core_menu_name).read_text())
            self.assertNotIn('admin/admins', core_menu)
            self.assertNotIn('admin/members', core_menu)

    def test_all_acl_and_menu_json_files_are_valid(self):
        acl_files = sorted(ACL_DIR.glob('*.json'))
        self.assertTrue(acl_files)
        for path in acl_files:
            with self.subTest(acl=path.name):
                data = json.loads(path.read_text())
                self.assertIsInstance(data, dict)
                self.assertEqual(list(data.keys()), [path.stem])
                desc = data[path.stem].get('description', '')
                self.assertIsInstance(desc, str)
                self.assertTrue(desc.strip())

        menu_files = sorted(MENU_DIR.glob('*.json'))
        self.assertTrue(menu_files)
        for path in menu_files:
            with self.subTest(menu=path.name):
                data = json.loads(path.read_text())
                self.assertIsInstance(data, dict)
                self.assertTrue(data)


class CoinstallLifecycleRecoveryTest(unittest.TestCase):
    """Area 2: Co-installation, upgrade-recovery, and clean removal lifecycle."""

    def make_coinstalled_root(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        root = base / 'root'
        log = base / 'log'
        root.mkdir()
        log.mkdir()

        for d in (
            'etc/config',
            'etc/crontabs',
            'etc/init.d',
            'etc/rc.d',
            'tmp/luci-modulecache',
            'usr/sbin',
            'var/lock',
            'var/run/easywrt-members',
        ):
            (root / d).mkdir(parents=True, exist_ok=True)

        rpcd = root / 'etc/init.d/rpcd'
        rpcd.write_text('#!/bin/sh\necho "rpcd $*" >> "$E2E_LOG/rpcd.log"\n')
        rpcd.chmod(0o755)

        members_init = root / 'etc/init.d/easywrt-members'
        members_init.write_text('#!/bin/sh\necho "easywrt-members $*" >> "$E2E_LOG/init.log"\n')
        members_init.chmod(0o755)

        members_cli = root / 'usr/sbin/easywrt-members'
        members_cli.write_text('#!/bin/sh\necho "cli $*" >> "$E2E_LOG/cli.log"\n')
        members_cli.chmod(0o755)

        nft_stub = base / 'fake-nft'
        nft_stub.write_text('#!/bin/sh\necho "nft $*" >> "$E2E_LOG/nft.log"\n')
        nft_stub.chmod(0o755)

        admins_cfg = root / 'etc/config/easywrt-admins'
        admins_data = (
            b"config settings 'settings'\n"
            b"\toption session_timeout '1800'\n\n"
            b"config account 'alice'\n"
            b"\toption role 'network_admin'\n"
            b"\toption display_name 'Alice'\n"
            b"\toption disabled '0'\n"
        )
        admins_cfg.write_bytes(admins_data)
        admins_cfg.chmod(0o600)

        members_cfg = root / 'etc/config/easywrt-members'
        members_data = (
            b"config settings 'settings'\n"
            b"\toption enabled '1'\n\n"
            b"config member 'kids'\n"
            b"\toption name 'Kids'\n"
            b"\tlist mac 'aa:bb:cc:dd:ee:01'\n"
            b"\toption pause_mode 'none'\n"
        )
        members_cfg.write_bytes(members_data)
        members_cfg.chmod(0o600)

        crontab = root / 'etc/crontabs/root'
        crontab.write_text(
            '0 3 * * * /usr/sbin/user-backup # keep-me\n'
            '* * * * * /usr/sbin/easywrt-members tick >/dev/null 2>&1 # easywrt-members\n'
            '15 4 * * * /usr/sbin/other-task\n'
        )
        (root / 'var/run/easywrt-members/state.json').write_text('{"paused":[]}\n')

        env = os.environ.copy()
        env.update({
            'EASYWRT_ROOT': str(root),
            'EASYWRT_PILOT_LIB': str(HOOK_LIB),
            'EASYWRT_MEMBERS_NFT': str(nft_stub),
            'E2E_LOG': str(log),
        })
        env.pop('IPKG_INSTROOT', None)
        env.pop('EASYWRT_RPCD_DEFER', None)
        env.pop('EASYWRT_PILOT_ACTION', None)
        return root, log, env, admins_data, members_data

    def run_hook(self, hook_path, action, env):
        run_env = env.copy()
        run_env['EASYWRT_PILOT_ACTION'] = action
        return subprocess.run(
            ['/bin/sh', str(hook_path)],
            env=run_env,
            capture_output=True,
            text=True,
        )

    def read_log(self, log, name):
        p = log / name
        return p.read_text() if p.exists() else ''

    def test_full_coinstall_upgrade_remove_recovery_and_reinstall_lifecycle(self):
        root, log, env, admins_data, members_data = self.make_coinstalled_root()
        admins_cfg = root / 'etc/config/easywrt-admins'
        members_cfg = root / 'etc/config/easywrt-members'
        admins_bak = root / 'var/run/easywrt/.easywrt-admins-config'
        members_bak = root / 'var/run/easywrt/.easywrt-members-config'
        crontab = root / 'etc/crontabs/root'

        # 1. Co-install both add-ons.
        res_a = self.run_hook(ADMINS_HOOK, 'install', env)
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        res_m = self.run_hook(MEMBERS_HOOK, 'install', env)
        self.assertEqual(res_m.returncode, 0, res_m.stderr)

        self.assertEqual(admins_cfg.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_cfg.stat().st_mode), 0o600)
        self.assertEqual(members_cfg.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_cfg.stat().st_mode), 0o600)
        self.assertIn('easywrt-members enable', self.read_log(log, 'init.log'))
        self.assertIn('easywrt-members restart', self.read_log(log, 'init.log'))
        self.assertGreaterEqual(self.read_log(log, 'rpcd.log').count('rpcd reload'), 2)

        # 2. Upgrade both add-ons (pre-upgrade + upgrade) and confirm config + 0600 preserved.
        for hook in (ADMINS_HOOK, MEMBERS_HOOK):
            r_pre = self.run_hook(hook, 'pre-upgrade', env)
            self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
            r_up = self.run_hook(hook, 'upgrade', env)
            self.assertEqual(r_up.returncode, 0, r_up.stderr)
            self.assertIn('updated', r_up.stderr)

        self.assertEqual(admins_cfg.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_cfg.stat().st_mode), 0o600)
        self.assertEqual(members_cfg.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_cfg.stat().st_mode), 0o600)
        self.assertIn('# keep-me', crontab.read_text())
        self.assertIn('# easywrt-members', crontab.read_text())

        # 3. Remove both add-ons (prerm/pre-deinstall), simulate opkg/apk deleting conffiles,
        #    then run post-remove recovery.
        res_a = self.run_hook(ADMINS_HOOK, 'remove', env)
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        res_m = self.run_hook(MEMBERS_HOOK, 'remove', env)
        self.assertEqual(res_m.returncode, 0, res_m.stderr)

        # Backups must exist with root-only 0600 permissions.
        self.assertTrue(admins_bak.is_file())
        self.assertEqual(admins_bak.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_bak.stat().st_mode) & 0o077, 0)

        self.assertTrue(members_bak.is_file())
        self.assertEqual(members_bak.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_bak.stat().st_mode) & 0o077, 0)

        # Members removal must clean up AdGuard, service, tagged cron, nftables, and runtime dir.
        self.assertIn('cli adguard-cleanup', self.read_log(log, 'cli.log'))
        self.assertIn('easywrt-members stop', self.read_log(log, 'init.log'))
        self.assertIn('easywrt-members disable', self.read_log(log, 'init.log'))
        nft_log = self.read_log(log, 'nft.log')
        self.assertIn('nft flush set inet fw4 paused_macs', nft_log)
        self.assertIn('nft delete chain inet fw4 easywrt_members_forward', nft_log)
        self.assertIn('nft delete set inet fw4 paused_macs', nft_log)
        self.assertFalse((root / 'var/run/easywrt-members').exists())

        # Unrelated cron lines stay intact; # easywrt-members line is stripped.
        cron_after = crontab.read_text()
        self.assertNotIn('# easywrt-members', cron_after)
        self.assertIn('0 3 * * * /usr/sbin/user-backup # keep-me', cron_after)
        self.assertIn('15 4 * * * /usr/sbin/other-task', cron_after)

        # Simulate package manager removing conffiles during removal/upgrade.
        admins_cfg.unlink()
        members_cfg.unlink()

        res_a = self.run_hook(ADMINS_HOOK, 'post-remove', env)
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        res_m = self.run_hook(MEMBERS_HOOK, 'post-remove', env)
        self.assertEqual(res_m.returncode, 0, res_m.stderr)

        # Both configs restored intact with 0600 permissions and backups cleaned up.
        self.assertTrue(admins_cfg.is_file())
        self.assertEqual(admins_cfg.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_cfg.stat().st_mode), 0o600)
        self.assertFalse(admins_bak.exists())

        self.assertTrue(members_cfg.is_file())
        self.assertEqual(members_cfg.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_cfg.stat().st_mode), 0o600)
        self.assertFalse(members_bak.exists())

        # 4. Reinstall both add-ons cleanly with preserved configs.
        res_a = self.run_hook(ADMINS_HOOK, 'install', env)
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        res_m = self.run_hook(MEMBERS_HOOK, 'install', env)
        self.assertEqual(res_m.returncode, 0, res_m.stderr)

        self.assertEqual(admins_cfg.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_cfg.stat().st_mode), 0o600)
        self.assertEqual(members_cfg.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_cfg.stat().st_mode), 0o600)

    def test_removing_one_addon_does_not_affect_the_other(self):
        root, _, env, admins_data, members_data = self.make_coinstalled_root()
        admins_cfg = root / 'etc/config/easywrt-admins'
        members_cfg = root / 'etc/config/easywrt-members'

        # Remove only members; admins config must remain untouched.
        self.assertEqual(self.run_hook(MEMBERS_HOOK, 'remove', env).returncode, 0)
        members_cfg.unlink()
        self.assertEqual(self.run_hook(MEMBERS_HOOK, 'post-remove', env).returncode, 0)

        self.assertEqual(admins_cfg.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_cfg.stat().st_mode), 0o600)
        self.assertEqual(members_cfg.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_cfg.stat().st_mode), 0o600)

        # Remove only admins; members config must remain untouched.
        self.assertEqual(self.run_hook(ADMINS_HOOK, 'remove', env).returncode, 0)
        admins_cfg.unlink()
        self.assertEqual(self.run_hook(ADMINS_HOOK, 'post-remove', env).returncode, 0)

        self.assertEqual(admins_cfg.read_bytes(), admins_data)
        self.assertEqual(stat.S_IMODE(admins_cfg.stat().st_mode), 0o600)
        self.assertEqual(members_cfg.read_bytes(), members_data)
        self.assertEqual(stat.S_IMODE(members_cfg.stat().st_mode), 0o600)


@unittest.skipUnless(BUILDS, 'requires local ucode with fs.so')
class CrossModuleRbacMatrixTest(unittest.TestCase):
    """Area 3: End-to-end cross-module RBAC matrix across core, admins, and members."""

    def load_all_acls(self):
        acls = {}
        for path in sorted(ACL_DIR.glob('*.json')):
            data = json.loads(path.read_text())
            acls.update(data)
        return acls

    def evaluate_role_acls_from_ucode(self, binary):
        """Load ROLE_ACLS directly from real cortex/admins.uc via ucode."""
        script = (
            'import { ROLE_ACLS, ROLE_LABELS } from "cortex.admins";\n'
            'print(sprintf("%J", { acls: ROLE_ACLS, labels: ROLE_LABELS }));\n'
        )
        out = run_ucode_script(binary, script, [OVERLAY / 'usr/share/ucode/*.uc'])
        return json.loads(out)

    def role_grants(self, role_acl, all_acls):
        """Resolve effective (ubus, uci, cgi_io) grants under OpenWrt rpcd semantics."""
        grants = {
            'read': {'ubus': {}, 'uci': set(), 'cgi-io': set()},
            'write': {'ubus': {}, 'uci': set(), 'cgi-io': set()},
        }
        for scope in ('read', 'write'):
            groups = role_acl[scope]
            selected = list(all_acls.keys()) if '*' in groups else groups
            for grp in selected:
                entry = all_acls.get(grp)
                if not entry:
                    continue
                block = entry.get(scope, {})
                for obj, methods in block.get('ubus', {}).items():
                    grants[scope]['ubus'].setdefault(obj, set()).update(methods)
                for cfg in block.get('uci', []):
                    grants[scope]['uci'].add(cfg)
                for cgi in block.get('cgi-io', []):
                    grants[scope]['cgi-io'].add(cgi)
        return grants

    def can_ubus(self, grants, scope, obj, method):
        methods = grants[scope]['ubus'].get(obj, set())
        return '*' in methods or method in methods

    def test_cross_module_rbac_matrix_from_real_admins_uc_and_acls(self):
        all_acls = self.load_all_acls()
        for required in (
            'easywrt-monitoring',
            'easywrt-network',
            'easywrt-system',
            'easywrt-self',
            'easywrt-admins',
            'easywrt-members',
        ):
            self.assertIn(required, all_acls)

        for binary in BUILDS:
            with self.subTest(binary=str(binary)):
                runtime = self.evaluate_role_acls_from_ucode(binary)
                role_acls = runtime['acls']
                self.assertEqual(set(role_acls.keys()), {'admin', 'network_admin', 'viewer'})
                self.assertEqual(runtime['labels'], {
                    'admin': 'Administrator',
                    'network_admin': 'Network Admin',
                    'viewer': 'Viewer',
                })

                # Verify explicit ACL profile alignment for admins & members.
                self.assertEqual(role_acls['admin'], {'read': ['*'], 'write': ['*']})
                self.assertIn('easywrt-members', role_acls['network_admin']['read'])
                self.assertIn('easywrt-members', role_acls['network_admin']['write'])
                self.assertNotIn('easywrt-admins', role_acls['network_admin']['read'])
                self.assertNotIn('easywrt-admins', role_acls['network_admin']['write'])
                self.assertNotIn('easywrt-system', role_acls['network_admin']['read'])
                self.assertNotIn('easywrt-system', role_acls['network_admin']['write'])

                self.assertIn('easywrt-members', role_acls['viewer']['read'])
                self.assertNotIn('easywrt-members', role_acls['viewer']['write'])
                self.assertEqual(role_acls['viewer']['write'], ['easywrt-self'])
                self.assertNotIn('easywrt-admins', role_acls['viewer']['read'])
                self.assertNotIn('easywrt-network', role_acls['viewer']['read'])
                self.assertNotIn('easywrt-system', role_acls['viewer']['read'])

                g = {
                    role: self.role_grants(role_acls[role], all_acls)
                    for role in ('admin', 'network_admin', 'viewer')
                }

                # 1. Core monitoring RPCs: read allowed for all 3 roles; monitoring ACL has no write.
                self.assertNotIn('write', all_acls['easywrt-monitoring'])
                for obj, method in (
                    ('system', 'board'),
                    ('system', 'info'),
                    ('network.interface', 'dump'),
                    ('cortex.live', 'sample'),
                    ('easywrt', 'health'),
                    ('easywrt', 'dependencies'),
                ):
                    for role in ('admin', 'network_admin', 'viewer'):
                        self.assertTrue(
                            self.can_ubus(g[role], 'read', obj, method),
                            f'{role} should read {obj}.{method}',
                        )

                # 2. Core network/DHCP/firewall RPCs & UCI: Admin + Network Admin write; Viewer denied.
                for cfg in ('network', 'dhcp', 'firewall', 'upnpd', 'ddns'):
                    self.assertIn(cfg, g['admin']['write']['uci'])
                    self.assertIn(cfg, g['network_admin']['write']['uci'])
                    self.assertNotIn(cfg, g['viewer']['write']['uci'])
                    self.assertNotIn(cfg, g['viewer']['read']['uci'])
                self.assertTrue(self.can_ubus(g['admin'], 'write', 'cortex.wan', 'mtu_probe'))
                self.assertTrue(self.can_ubus(g['network_admin'], 'write', 'cortex.wan', 'mtu_probe'))
                self.assertFalse(self.can_ubus(g['viewer'], 'write', 'cortex.wan', 'mtu_probe'))

                # 3. Core system/backup/update/addons RPCs & UCI: Admin ONLY; Network Admin & Viewer denied.
                for obj, method in (
                    ('easywrt.update', 'check'),
                    ('easywrt.update', 'install'),
                    ('easywrt.update', 'set_auto'),
                    ('easywrt.addons', 'mode_apply'),
                    ('easywrt.addons', 'feature_apply'),
                    ('easywrt.backup', 'create'),
                    ('easywrt.backup', 'download'),
                    ('easywrt.backup', 'delete'),
                    ('cortex.isp', 'set_settings'),
                ):
                    self.assertTrue(self.can_ubus(g['admin'], 'write', obj, method))
                    self.assertFalse(
                        self.can_ubus(g['network_admin'], 'write', obj, method),
                        f'network_admin must not write {obj}.{method}',
                    )
                    self.assertFalse(
                        self.can_ubus(g['viewer'], 'write', obj, method),
                        f'viewer must not write {obj}.{method}',
                    )
                for cfg in ('system', 'luci'):
                    self.assertIn(cfg, g['admin']['write']['uci'])
                    self.assertNotIn(cfg, g['network_admin']['write']['uci'])
                    self.assertNotIn(cfg, g['viewer']['write']['uci'])
                self.assertIn('exec', g['admin']['read']['cgi-io'])
                self.assertNotIn('exec', g['network_admin']['read']['cgi-io'])
                self.assertNotIn('exec', g['viewer']['read']['cgi-io'])

                # 4. Self-service easywrt.admins (whoami, change_my_password): allowed for ALL 3 roles.
                for role in ('admin', 'network_admin', 'viewer'):
                    self.assertTrue(
                        self.can_ubus(g[role], 'read', 'easywrt.admins', 'whoami'),
                        f'{role} must read easywrt.admins.whoami',
                    )
                    self.assertTrue(
                        self.can_ubus(g[role], 'write', 'easywrt.admins', 'change_my_password'),
                        f'{role} must call easywrt.admins.change_my_password',
                    )

                # 5. Admin management & SSH RPCs: Admin ONLY; Network Admin & Viewer denied.
                for method in ('list', 'sessions', 'ssh_get'):
                    self.assertTrue(self.can_ubus(g['admin'], 'read', 'easywrt.admins', method))
                    self.assertFalse(self.can_ubus(g['network_admin'], 'read', 'easywrt.admins', method))
                    self.assertFalse(self.can_ubus(g['viewer'], 'read', 'easywrt.admins', method))
                for method in (
                    'create',
                    'update',
                    'reset_password',
                    'delete',
                    'revoke_session',
                    'revoke_other_sessions',
                    'set_timeout',
                    'ssh_key_add',
                    'ssh_key_delete',
                    'ssh_settings_set',
                ):
                    self.assertTrue(self.can_ubus(g['admin'], 'write', 'easywrt.admins', method))
                    self.assertFalse(self.can_ubus(g['network_admin'], 'write', 'easywrt.admins', method))
                    self.assertFalse(self.can_ubus(g['viewer'], 'write', 'easywrt.admins', method))
                self.assertIn('easywrt-admins', g['admin']['read']['uci'])
                self.assertIn('easywrt-admins', g['admin']['write']['uci'])
                self.assertNotIn('easywrt-admins', g['network_admin']['read']['uci'])
                self.assertNotIn('easywrt-admins', g['network_admin']['write']['uci'])
                self.assertNotIn('easywrt-admins', g['viewer']['read']['uci'])
                self.assertNotIn('easywrt-admins', g['viewer']['write']['uci'])

                # 6. Household People (easywrt.members) RPCs:
                #    read (list, status) for all 3; write (save, delete, pause, resume, apply)
                #    for Admin + Network Admin; write denied for Viewer.
                for method in ('list', 'status'):
                    for role in ('admin', 'network_admin', 'viewer'):
                        self.assertTrue(
                            self.can_ubus(g[role], 'read', 'easywrt.members', method),
                            f'{role} must read easywrt.members.{method}',
                        )
                for method in ('save', 'delete', 'pause', 'resume', 'apply'):
                    self.assertTrue(self.can_ubus(g['admin'], 'write', 'easywrt.members', method))
                    self.assertTrue(self.can_ubus(g['network_admin'], 'write', 'easywrt.members', method))
                    self.assertFalse(
                        self.can_ubus(g['viewer'], 'write', 'easywrt.members', method),
                        f'viewer must not write easywrt.members.{method}',
                    )


    def test_rpcd_plugin_methods_match_acl_declarations_exactly(self):
        all_acls = self.load_all_acls()
        admins_acl_methods = (
            set(all_acls['easywrt-self']['read']['ubus']['easywrt.admins'])
            | set(all_acls['easywrt-self']['write']['ubus']['easywrt.admins'])
            | set(all_acls['easywrt-admins']['read']['ubus']['easywrt.admins'])
            | set(all_acls['easywrt-admins']['write']['ubus']['easywrt.admins'])
        )
        members_acl_methods = (
            set(all_acls['easywrt-members']['read']['ubus']['easywrt.members'])
            | set(all_acls['easywrt-members']['write']['ubus']['easywrt.members'])
        )

        # Load the real RPCD plugin exports via ucode (with stub uci for members).
        for binary in BUILDS:
            with self.subTest(binary=str(binary)):
                admins_script = (
                    f'const plugin = loadfile("{OVERLAY / "usr/share/rpcd/ucode/easywrt-admins.uc"}", {{ raw_mode: true }})();\n'
                    'print(sprintf("%J", keys(plugin["easywrt.admins"])));\n'
                )
                admins_out = run_ucode_script(binary, admins_script, [OVERLAY / 'usr/share/ucode/*.uc'])
                self.assertEqual(set(json.loads(admins_out)), admins_acl_methods)

                with tempfile.TemporaryDirectory() as tmp:
                    stub_dir = Path(tmp)
                    (stub_dir / 'uci.uc').write_text('export function cursor() { return {}; };\n')
                    members_script = (
                        f'const plugin = loadfile("{OVERLAY / "usr/share/rpcd/ucode/easywrt-members.uc"}", {{ raw_mode: true }})();\n'
                        'print(sprintf("%J", keys(plugin["easywrt.members"])));\n'
                    )
                    members_out = run_ucode_script(
                        binary,
                        members_script,
                        [stub_dir / '*.uc', OVERLAY / 'usr/share/ucode/*.uc'],
                    )
                    self.assertEqual(set(json.loads(members_out)), members_acl_methods)


@unittest.skipUnless(BUILDS, 'requires local ucode with fs.so')
class CombinedTimelineAuditTest(unittest.TestCase):
    """Area 4: Interleaved easywrt-admins & easywrt-members timeline audit parsing."""

    def run_timeline(self, binary, lines, tz='UTC'):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mod_dir = base / 'cortex'
            mod_dir.mkdir()
            logfile = base / 'logread'
            fixture = base / 'fixture'
            fixture.write_text('\n'.join(lines) + '\n')
            logfile.write_text(f'#!/bin/sh\ncat "{fixture}"\n')
            logfile.chmod(0o700)

            src = (CORTEX_DIR / 'timeline.uc').read_text()
            src = (
                src.replace("const LOGREAD = '/sbin/logread';", f"const LOGREAD = '{logfile}';")
                .replace(
                    "const HISTORY = '/usr/share/ucode/cortex/eventhistory.uc';",
                    f"const HISTORY = '{mod_dir / 'eventhistory.uc'}';",
                )
                .replace(
                    "const MARKER = '/etc/easywrt-analytics/events.enabled';",
                    f"const MARKER = '{base / 'events.enabled'}';",
                )
            )
            (mod_dir / 'timeline.uc').write_text(src)

            script = 'import { snapshot } from "cortex.timeline";\nprint(sprintf("%J", snapshot()));\n'
            env = dict(os.environ, TZ=tz)
            out = run_ucode_script(binary, script, [base / '*.uc'], env=env)
            return json.loads(out)

    def test_interleaved_admins_and_members_audit_events_parse_cleanly_without_leaks(self):
        fp = 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG'
        timed_until = ts(2026, 1, 1, 11, 30, 0)
        lines = [
            'Mon Jan  1 10:00:00 2026 auth.notice easywrt-admins: account_created actor=root target=alice role=network_admin',
            'Mon Jan  1 10:00:01 2026 daemon.notice easywrt-members: paused manual member=kids name=Kids',
            f'Mon Jan  1 10:00:02 2026 auth.notice easywrt-admins: ssh_key_added actor=root type=ssh-ed25519 fp={fp}',
            f'Mon Jan  1 10:00:03 2026 daemon.notice easywrt-members: paused timed member=alex until={timed_until} name=Alex',
            'Mon Jan  1 10:00:04 2026 auth.notice easywrt-admins: session_revoked actor=root target=alice',
            'Mon Jan  1 10:00:05 2026 daemon.notice easywrt-members: resumed manual member=kids name=Kids',
            'Mon Jan  1 10:00:06 2026 auth.notice easywrt-admins: ssh_settings_updated actor=root enable=1 password_auth=0 root_password_auth=0 lan_only=1',
            'Mon Jan  1 10:00:07 2026 daemon.notice easywrt-members: paused schedule member=kids name=Kids',
            'Mon Jan  1 10:00:08 2026 auth.notice easywrt-admins: password_changed actor=alice target=alice mode=self revoked=1',
            'Mon Jan  1 10:00:09 2026 daemon.notice easywrt-members: resumed schedule member=kids name=Kids',
            'Mon Jan  1 10:00:10 2026 daemon.notice easywrt-members: resumed expired member=alex name=Alex',
            'Mon Jan  1 10:00:11 2026 auth.notice easywrt-admins: account_deleted actor=root target=alice revoked=1',
            # Adversarial / secret-bearing lines must be completely dropped.
            'Mon Jan  1 10:00:12 2026 auth.notice easywrt-admins: account_created actor=root target=mallory role=admin password=SuperSecretPw99!',
            f'Mon Jan  1 10:00:13 2026 auth.notice easywrt-admins: ssh_key_added actor=root type=ssh-ed25519 fp={fp} blob=AAAAB3SecretKeyMaterial',
            'Mon Jan  1 10:00:14 2026 auth.notice easywrt-admins: session_revoked actor=root target=alice ref=s_deadbeefcafebabe',
            'Mon Jan  1 10:00:15 2026 daemon.notice easywrt-members: paused manual member=bad;id name=Exploit',
        ]

        for binary in BUILDS:
            with self.subTest(binary=str(binary)):
                doc = self.run_timeline(binary, lines, tz='UTC')
                events = doc['events']
                admin_events = [e for e in events if e['source'] == 'easywrt-admins']
                member_events = [e for e in events if e['source'] == 'members']

                self.assertEqual(len(admin_events), 6)
                self.assertEqual(len(member_events), 6)
                self.assertEqual(len(events), 12)

                # Events must be returned in descending chronological order.
                times = [e['time'] for e in events]
                self.assertEqual(times, sorted(times, reverse=True))

                by_time = {e['time']: e for e in events}
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 0)]['action'], 'Admin account created')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 0)]['detail'], 'alice (Network Admin) by root')

                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 1)]['action'], 'Internet paused')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 1)]['device'], 'Kids')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 1)]['detail'], 'Manual pause')

                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 2)]['action'], 'SSH key added')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 2)]['detail'], f'ssh-ed25519 ({fp}) by root')

                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 3)]['action'], 'Internet paused')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 3)]['device'], 'Alex')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 3)]['detail'], 'Timed until 11:30')

                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 4)]['action'], 'Admin session signed out')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 5)]['action'], 'Internet resumed')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 5)]['detail'], 'Manual resume')

                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 6)]['action'], 'SSH settings updated')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 7)]['detail'], 'Scheduled pause')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 8)]['action'], 'Admin password changed')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 9)]['detail'], 'Schedule ended')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 10)]['detail'], 'Timed pause ended')
                self.assertEqual(by_time[ts(2026, 1, 1, 10, 0, 11)]['action'], 'Admin account deleted')

                # Zero secret or malformed line leakage in serialized output.
                blob = json.dumps(doc)
                for secret in (
                    'SuperSecretPw99!',
                    'AAAAB3SecretKeyMaterial',
                    'deadbeefcafebabe',
                    'mallory',
                    'Exploit',
                    'bad;id',
                ):
                    self.assertNotIn(secret, blob)


if __name__ == '__main__':
    unittest.main()
