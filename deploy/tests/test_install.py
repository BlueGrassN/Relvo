"""Exercise install.sh with temporary release archives and synthetic services."""
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

DEPLOY = Path(__file__).resolve().parents[1]
INSTALL = (DEPLOY / 'install.sh').read_text()


def section(start, end):
    begin = INSTALL.index(start)
    return INSTALL[begin:INSTALL.index(end, begin)]


class LatestRelease(unittest.TestCase):
    def test_no_arguments_and_preview_use_only_latest_panel(self):
        # Stop before any I/O and inspect the real argument parser's result.
        probe = INSTALL[:INSTALL.index('detect_arch; detect_init')] + '''
printf '%s\\n' "$component" "$mirror" "$dry_run" "$verify_only"
}
relvo_install "$@"
'''
        for flags, dry, verify in [([], '0', '0'), (['--dry-run'], '1', '0'),
                                   (['--verify-only'], '0', '1')]:
            with self.subTest(flags=flags):
                result = subprocess.run(['/bin/sh', '-s', '--', *flags], input=probe,
                                        text=True, capture_output=True, check=True)
                self.assertEqual(result.stdout.splitlines(), [
                    'panel', 'https://github.com/BlueGrassN/Relvo/releases/latest/download',
                    dry, verify])

    def test_missing_source_for_explicit_component_remains_an_error(self):
        result = subprocess.run(['/bin/sh', '-s', '--', '--component', 'agent', '--dry-run'],
                                input=INSTALL, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('exactly one source required', result.stderr)

    def test_truncated_pipe_does_not_start_installation(self):
        script = INSTALL[:INSTALL.index('# Require native lifecycle')]
        result = subprocess.run(['/bin/sh', '-s', '--', '--dry-run'],
                                input=script, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')


class OfflineRelease(unittest.TestCase):
    """Exercise the complete verification path without curl or OpenSSL."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='relvo-offline-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tools = self.root / 'tools'
        self.stage = self.root / 'stage'
        self.release = self.root / 'release'
        for directory in (self.tools, self.stage, self.release):
            directory.mkdir()
        for name in ('awk', 'basename', 'cat', 'cp', 'dirname', 'gzip', 'mkdir',
                     'mktemp', 'mv', 'od', 'rm', 'sha256sum', 'tar', 'tr', 'wc'):
            (self.tools / name).symlink_to(shutil.which(name))
        self.sums = self.release / 'SHA256SUMS.txt'
        self.agent = 'relvo-agent'
        self.binary = self.elf('amd64')
        self.package([(self.agent, self.binary)])

    @staticmethod
    def elf(arch):
        # Only the ELF identification, file type and machine, never executable.
        return b'\x7fELF\x02\x01\x01' + bytes(9) + bytes([2, 0, 62 if arch == 'amd64' else 183, 0])

    def package(self, entries, binary='relvo-agent', arch='amd64'):
        self.archive = self.release / f'{binary}-linux-{arch}.tar.gz'
        with tarfile.open(self.archive, 'w:gz') as archive:
            for name, data in entries:
                item = tarfile.TarInfo(name)
                if isinstance(data, str):
                    item.type = tarfile.SYMTYPE
                    item.linkname = data
                    archive.addfile(item)
                else:
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.sums.write_text(f'{self.digest}  {self.archive.name}\n')

    def verify(self, error=None, *, component='agent', machine='x86_64'):
        uname = self.tools / 'uname'
        uname.write_text(f'#!/bin/sh\necho {machine}\n')
        uname.chmod(0o700)
        result = subprocess.run(
            ['/bin/sh', DEPLOY / 'install.sh', '--verify-only', '--component', component,
             '--offline', self.release], env=dict(PATH=str(self.tools), TMPDIR=str(self.stage)),
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(list(self.stage.iterdir()), [])
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('no installation performed', result.stdout)

    def test_minimal_release_and_binary_checksum_notation(self):
        self.verify()
        self.package([('relvo', self.elf('arm64'))], 'relvo', 'arm64')
        self.sums.write_text(f'{self.digest.upper()} *{self.archive.name}\r\n')
        self.verify(component='cli', machine='aarch64')

    def test_missing_manifest_or_archive(self):
        entry = self.sums.read_bytes()
        self.sums.unlink()
        self.verify('offline SHA256SUMS.txt missing')
        self.sums.write_bytes(entry)
        self.archive.unlink()
        self.verify('offline relvo-agent-linux-amd64.tar.gz missing')

    def test_empty_duplicate_and_malformed_manifest_entries(self):
        line = self.sums.read_text()
        other = line.replace('amd64', 'arm64')
        for text in ('', other, line * 2, line + line.replace('  ', ' *'),
                     line + other * 2, line + 'broken\n', line.rstrip() + ' extra\n',
                     line + other[1:], line + 'Z' + other[1:],
                     line + other.replace('  ', '  ../')):
            with self.subTest(text=text):
                self.sums.write_text(text)
                self.verify('SHA256SUMS.txt entry')

    def test_wrong_digest_or_damaged_archive(self):
        self.archive.write_bytes(self.archive.read_bytes() + b'damaged')
        self.verify('sha256 mismatch')
        self.archive.write_bytes(b'invalid gzip stream')
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.sums.write_text(f'{digest}  {self.archive.name}\n')
        self.verify('cannot inspect archive')

    def test_duplicate_unexpected_and_link_members(self):
        entry = (self.agent, self.binary)
        for entries in ([entry, entry], [entry, ('./relvo-agent', self.binary)],
                        [entry, ('extra', b'')], [('relvo', self.binary)],
                        [(self.agent, 'other')]):
            with self.subTest(names=[name for name, _ in entries]):
                self.package(entries)
                self.verify('archive member')

    def test_native_architecture_and_header_checks(self):
        self.package([(self.agent, self.elf('arm64'))])
        self.verify('architecture mismatch')
        self.package([(self.agent, b'bad')])
        self.verify('invalid native executable header')
        self.verify('unsupported architecture', machine='unknown')

    def test_missing_header_reader(self):
        (self.tools / 'od').unlink()
        self.verify('od or hexdump is required')

    @unittest.skipUnless(shutil.which('hexdump'), 'requires hexdump')
    def test_hexdump_only_checks_the_same_elf_fields(self):
        (self.tools / 'od').unlink()
        (self.tools / 'hexdump').symlink_to(shutil.which('hexdump'))
        self.verify()
        self.package([(self.agent, self.binary[:16] + b'\x03' + self.binary[17:] + b'payload')])
        self.verify()
        for header, error in (
            (self.binary[:19], 'invalid native executable header'),
            (b'!' + self.binary[1:], 'expected a 64-bit little-endian ELF'),
            (self.binary[:16] + b'\x01' + self.binary[17:], 'invalid ELF executable type'),
            (self.elf('arm64'), 'architecture mismatch'),
        ):
            with self.subTest(error=error):
                self.package([(self.agent, header)])
                self.verify(error)

    def test_bundled_agents_and_sidecars(self):
        entries = [('relvo-panel', self.binary)]
        for arch in ('amd64', 'arm64'):
            name = 'packages/relvo-agent-linux-' + arch
            data = self.elf(arch)
            digest = hashlib.sha256(data).hexdigest().encode() + b'\n'
            entries.extend([(name, data), (name + '.sha256', digest)])
        self.package(entries, 'relvo-panel')
        self.verify(component='panel')
        for files, error in (
            (entries[:-1], 'missing bundled Agent or checksum'),
            (entries + [entries[-1]], 'archive member'),
            (entries[:-1] + [(name + '.sha256', digest * 2)], 'invalid checksum sidecar'),
            (entries[:-1] + [(name + '.sha256', b'0' * 64)], 'sha256 mismatch'),
        ):
            with self.subTest(error=error):
                self.package(files, 'relvo-panel')
                self.verify(error, component='panel')


class ServiceInstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='relvo-service-fixture-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        tools = self.root / 'tools'
        tools.mkdir()
        # No account, service manager or network utilities on this PATH.
        for name in ('chmod', 'cp', 'grep', 'mkdir', 'mktemp', 'mv', 'ln', 'rm',
                     'sh', 'tar', 'sha256sum', 'cat', 'awk', 'tr', 'basename', 'ls'):
            (tools / name).symlink_to(shutil.which(name))
        packages = self.root / 'packages'
        packages.mkdir()
        for arch in ('amd64', 'arm64'):
            data = f'Agent {arch}'.encode()
            binary = packages / ('relvo-agent-linux-' + arch)
            binary.write_bytes(data)
            binary.with_suffix('.sha256').write_text(hashlib.sha256(data).hexdigest() + '\n')
        (self.root / 'ready').mkdir()
        for name in ('relvo', 'relvo-panel', 'relvo-agent'):
            (self.root / 'ready' / name).write_text("""#!/bin/sh
case "$*" in
  --help) echo '  service ...'; echo '  enroll ...';;
  'service install') echo "${0##*/}" >>registered;;
  *) exit 2;;
esac
""")

    def run_install(self, component='all', *, fail_owner=False, init='systemd', enroll=False):
        # Execute just the reviewed provisioning functions and final install
        # loop. Keep every filesystem operation rooted under the fixture.
        script = r"""
set -eu
umask 077
install_token=fixture
workdir=.
panel_base=
cache_src=./packages
su() {
  case "$4" in
    *' enroll '*) [ "$5" = relvo-agent ] || exit 12;;
    *) [ "$5" = relvo-panel ] || exit 13;;
  esac
  /bin/sh -c "$4"
}
die() { echo "$*" >&2; exit 1; }
warn() { echo "$*" >&2; }
log() { :; }
id() { [ -f "user-$1" ]; }
groupadd() { [ ! -f "group-$2" ] && : >"group-$2"; }
useradd() {
  for name do :; done
  [ -f "group-$name" ] || exit 1
  case " $* " in
    *" -g $name "*) : >"user-$name";;
    *) exit 9;;
  esac
}
chown() { [ "$FAIL_OWNER" = 0 ] && echo "$1 $2" >>ownership; }
chgrp() { [ "$1" = relvo-agent ] && echo "$1" >>config-group; }
"""
        script += section('lower() {', 'check_archive() {')
        script += """
for artifact in packages/relvo-agent-linux-*64; do
  verify_sidecar "$artifact" "$artifact.sha256" normalize
done
"""
        script += section('selected() {', 'source_desc() {')
        script += section('  if [ "$init" = procd ]; then\n    for _bin in relvo-panel relvo-agent;', '  if [ "$enroll" -eq 1 ]; then')
        script += section('ensure_user() {', 'write_header_file() {')
        script += section('deploy_panel_cache() {', 'workdir=$(mktemp -d')
        script += section('# Require native lifecycle', 'if [ "$sysctl_flag"')
        for prefix in ('/usr/local/bin', '/etc/', '/var/lib/'):
            script = script.replace(prefix, '.' + prefix)
        env = dict(PATH=str(self.root / 'tools'), component=component, init=init, enroll=str(int(enroll)),
                   FAIL_OWNER='1' if fail_owner else '0')
        return subprocess.run(['/bin/sh', '-c', script], cwd=self.root, env=env,
                              capture_output=True, text=True, timeout=10)

    def test_fresh_host_preserves_enrollment_for_later(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('agent binary installed only', result.stderr)
        self.assertEqual((self.root / 'registered').read_text(), 'relvo-panel\n')
        state = self.root / 'var/lib/relvo'
        self.assertEqual(state.stat().st_mode & 0o777, 0o755)
        owners = (self.root / 'ownership').read_text().splitlines()
        self.assertIn('root:root ./var/lib/relvo', owners)
        for role in ('relvo-agent', 'relvo-panel'):
            self.assertTrue((self.root / f'user-{role}').exists())
            self.assertEqual((state / role).stat().st_mode & 0o777, 0o700)
            self.assertIn(f'{role}:{role} ./var/lib/relvo/{role}', owners)
        for artifact in (self.root / 'packages').iterdir():
            cached = self.root / 'var/lib/relvo/relvo-panel/pkg-cache' / artifact.name
            self.assertEqual(cached.read_bytes(), artifact.read_bytes())
        binary = self.root / 'usr/local/bin/relvo-agent'
        for path in (binary, binary.parent, binary.parent.parent):
            self.assertEqual(path.stat().st_mode & 0o777, 0o755)

    def test_reinstall_keeps_existing_config_and_identity(self):
        (self.root / 'group-relvo-agent').touch()
        etc = self.root / 'etc/relvo'
        etc.mkdir(parents=True)
        state = self.root / 'var/lib/relvo/relvo-agent'
        state.mkdir(parents=True)
        (state.parent / 'relvo-panel').mkdir()
        original = [etc / 'agent.toml', etc / 'relvo-panel.toml', state / 'node_id.txt']
        for file in original:
            file.write_text('fixture')
        result = self.run_install('agent')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'registered').read_text(), 'relvo-agent\n')
        self.assertNotIn('relvo-panel', (self.root / 'ownership').read_text())
        for file in original:
            self.assertEqual(file.read_text(), 'fixture')

    def test_ownership_failure_stops_before_binary_replacement(self):
        old = self.root / 'usr/local/bin/relvo-panel'
        old.parent.mkdir(parents=True)
        old.write_text('original')
        result = self.run_install('panel', fail_owner=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('chown', result.stderr)
        self.assertEqual(old.read_text(), 'original')
        self.assertFalse((self.root / 'registered').exists())

    def test_openwrt_working_directories_survive_volatile_var(self):
        result = self.run_install(init='procd')
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ('relvo-agent', 'relvo-panel'):
            state = self.root / 'etc/relvo' / name
            self.assertTrue(state.is_dir())
            (state / 'fixture').write_text('state')
        self.assertFalse((self.root / 'var/lib/relvo').exists())
        (self.root / 'var').mkdir(exist_ok=True)
        shutil.rmtree(self.root / 'var')
        result = self.run_install(init='procd')
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ('relvo-agent', 'relvo-panel'):
            self.assertEqual((self.root / 'etc/relvo' / name / 'fixture').read_text(), 'state')

    def test_openwrt_stops_on_alternate_state_without_moving_or_clearing_it(self):
        for role in ('agent', 'panel'):
            with self.subTest(role=role):
                state = self.root / f'var/lib/relvo/relvo-{role}'
                state.mkdir(parents=True)
                record = state / '.checkpoint'
                record.write_text('preserved')
                result = self.run_install(role, init='procd')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('OpenWrt state conflict', result.stderr)
                self.assertEqual(record.read_text(), 'preserved')
                self.assertFalse((self.root / 'etc').exists())
                self.assertFalse((self.root / 'registered').exists())

    def test_failed_enroll_leaves_retryable_final_config(self):
        cfg = self.root / 'agent.toml'
        cfg.write_text('[enroll]\nbase_url = "https://panel.test"\n')
        result = self.run_install('agent', init='procd', enroll=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('enrollment failed', result.stderr)
        self.assertFalse((self.root / 'registered').exists())
        self.assertEqual((self.root / 'etc/relvo/agent.toml').read_bytes(), cfg.read_bytes())

    def test_normalizes_two_column_bundled_checksums_before_publication(self):
        binary = self.root / 'packages/relvo-agent-linux-amd64'
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        binary.with_suffix('.sha256').write_text(f'{digest.upper()}  {binary.name}\n')
        result = self.run_install('panel')
        self.assertEqual(result.returncode, 0, result.stderr)
        cache = self.root / 'var/lib/relvo/relvo-panel/pkg-cache'
        self.assertEqual((cache / f'{binary.name}.sha256').read_text(), digest + '\n')
        self.assertFalse((self.root / 'user-relvo-agent').exists())

    def test_agent_enroll_uses_the_agent_group_and_service_identity(self):
        (self.root / 'agent.toml').write_text('[enroll]\nbase_url = "https://panel.test"\n')
        (self.root / 'ready/relvo-agent').write_text("""#!/bin/sh
case "$1" in
  --help) echo '  enroll ...'; echo '  service ...';;
  enroll) echo endpoint > ./var/lib/relvo/relvo-agent/agent_endpoints.txt;;
  service) echo agent >>registered;;
  *) exit 2;;
esac
""")
        result = self.run_install('agent', enroll=True, init='openrc')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'config-group').read_text(), 'relvo-agent\n')
        self.assertEqual((self.root / 'etc/relvo/agent.toml').stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.root / 'registered').read_text(), 'agent\n')
        self.assertFalse((self.root / 'user-relvo-panel').exists())

    def test_missing_native_service_command_stops_before_replacement(self):
        (self.root / 'ready/relvo-panel').write_text('#!/bin/sh\necho serve\n')
        result = self.run_install('panel')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('lacks native service support', result.stderr)
        self.assertFalse((self.root / 'usr/local/bin/relvo-panel').exists())


class Download(unittest.TestCase):
    def test_download_enforces_the_actual_size_without_a_content_length(self):
        # The fake client ignores --max-filesize, like curl with unknown length.
        script = """
header_file=
curl() {
  while [ "$1" != -o ]; do shift; done
  printf '12345' > "$2"
  printf '200'
}
""" + section('download() (', 'fetch() {') + """
download https://fixture.invalid/file output 5 || exit 1
if download https://fixture.invalid/file output 4; then exit 2; fi
"""
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['/bin/sh', '-ec', script], cwd=tmp, check=True, timeout=5)


class ServiceRemoval(unittest.TestCase):
    def test_purge_orphaned_agent_preserves_the_operator_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for tool in ('dirname', 'rm'):
                (root / tool).symlink_to(shutil.which(tool))
            config = root / 'etc/relvo/agent.toml'
            config.parent.mkdir(parents=True)
            config.write_text('operator config')
            inactive = root / 'etc/relvo/relvo-agent/data'
            inactive.parent.mkdir(parents=True)
            similar = root / 'etc/relvo/relvo-agent.toml'
            for file in (inactive, similar):
                file.write_text('keep')
            state = root / 'var/lib/relvo/relvo-agent'
            state.mkdir(parents=True)
            unit = root / 'etc/systemd/system/relvo-agent.service'
            unit.parent.mkdir(parents=True)
            unit.touch()
            script = """
id() { echo 0; }
cat() { echo systemd; }
systemctl() { echo "$*" >>service-actions; }
""" + (DEPLOY / 'uninstall.sh').read_text()
            for prefix in ('/usr/local/bin', '/etc/', '/var/lib/'):
                script = script.replace(prefix, '.' + prefix)
            env = dict(PATH=tmp, RELVO_CONFIRM_PURGE='purge-data')
            command = ['/bin/sh', '-c', script, 'fixture', '--purge', '--component', 'agent']
            preview = subprocess.run([*command, '--dry-run'], cwd=root, env=env, check=True,
                                     capture_output=True, text=True, timeout=10)
            self.assertIn('would preserve ./etc/relvo/agent.toml', preview.stdout)
            self.assertTrue(unit.exists() and state.exists())
            subprocess.run(command, cwd=root, env=env, check=True, capture_output=True, timeout=10)
            self.assertFalse(unit.exists() or state.exists())
            self.assertEqual(config.read_text(), 'operator config')
            self.assertEqual(inactive.read_text(), 'keep')
            self.assertEqual(similar.read_text(), 'keep')
            self.assertEqual((root / 'service-actions').read_text().splitlines(),
                             ['disable --now relvo-agent', 'daemon-reload'])

    def test_panel_purge_and_preview_select_only_the_active_state_and_config(self):
        for init in ('systemd', 'openrc-init', 'procd'):
            with self.subTest(init=init), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for tool in ('dirname', 'rm'):
                    (root / tool).symlink_to(shutil.which(tool))
                active = root / 'var/lib/relvo/relvo-panel'
                inactive = root / 'etc/relvo/relvo-panel'
                if init == 'procd':
                    active, inactive = inactive, active
                config = root / 'etc/relvo/relvo-panel.toml'
                preserved = [inactive / 'panel.db', config.with_suffix('.toml.bak'),
                             root / 'etc/relvo/agent.toml']
                for file in (active / 'panel.db', config, *preserved):
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text('fixture')
                script = """
id() { echo 0; }
cat() { echo "$FAKE_INIT"; }
""" + (DEPLOY / 'uninstall.sh').read_text()
                for prefix in ('/usr/local/bin', '/etc/', '/var/lib/'):
                    script = script.replace(prefix, '.' + prefix)
                env = dict(PATH=tmp, FAKE_INIT=init, RELVO_CONFIRM_PURGE='purge-data')
                command = ['/bin/sh', '-c', script, 'fixture', '--purge', '--component', 'panel']
                preview = subprocess.run([*command, '--dry-run'], cwd=root, env=env, check=True,
                                         capture_output=True, text=True, timeout=10)
                self.assertIn(f'would delete ./{active.relative_to(root)}', preview.stdout)
                self.assertIn('would delete ./etc/relvo/relvo-panel.toml', preview.stdout)
                self.assertNotIn(f'would delete ./{inactive.relative_to(root)}\n', preview.stdout)
                self.assertTrue(active.is_dir() and config.is_file())
                subprocess.run(command, cwd=root, env=env, check=True, capture_output=True, timeout=10)
                self.assertFalse(active.exists() or config.exists())
                for file in preserved:
                    self.assertEqual(file.read_text(), 'fixture')

    def test_failed_stop_preserves_unit_and_state_even_with_purge(self):
        for init in ('systemd', 'openrc-init', 'procd'):
            with self.subTest(init=init), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'dirname').symlink_to(shutil.which('dirname'))
                unit = root / ('etc/systemd/system/relvo-panel.service' if init == 'systemd'
                               else 'etc/init.d/relvo-panel')
                unit.parent.mkdir(parents=True)
                for stub in (root / 'systemctl', root / 'rc-service', unit):
                    stub.write_text('#!/bin/sh\necho called >stop-attempt\nexit 1\n')
                    stub.chmod(0o700)
                # No real rm, supervisor or installer is available in this test.
                script = """
id() { echo 0; }
cat() { echo "$FAKE_INIT"; }
rm() { echo attempted >removal; }
""" + (DEPLOY / 'uninstall.sh').read_text()
                for prefix in ('/usr/local/bin', '/etc/', '/var/lib/'):
                    script = script.replace(prefix, '.' + prefix)
                env = dict(PATH=tmp, FAKE_INIT=init, RELVO_CONFIRM_PURGE='purge-data')
                result = subprocess.run(['/bin/sh', '-c', script, 'fixture', '--purge',
                                         '--component', 'panel'], cwd=root, env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('cannot stop', result.stderr)
                self.assertTrue((root / 'stop-attempt').exists())
                self.assertFalse((root / 'removal').exists())


if __name__ == '__main__':
    unittest.main()
