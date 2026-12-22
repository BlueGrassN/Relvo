#!/usr/bin/env python3
"""Run native recovery scenarios in a disposable network and PID namespace."""
import argparse
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from signed_tunnel_fixture.local import configure_loopback, process_alive, wait_until


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--panel', type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument('--agent', type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument('--case', choices=[
        'alerts', 'restore', 'restore-crl', 'billing', 'rule', 'workspace', 'expiry', 'diag', 'diag-path',
        'diag-listener', 'certificate', 'revoke', 'certificate-reconnect', 'certificate-expired',
        'certificate-capped', 'restore-renewed',
        'certificate-refresh', 'certificate-refresh-reconnect',
    ], required=True)
    parser.add_argument('--clock', type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument('--parent-netns-fd', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--parent-mntns-fd', type=int, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not __debug__:
        parser.error('enable Python assertions')
    if options.parent_netns_fd is None:
        parent = os.open('/proc/self/ns/net', os.O_RDONLY)
        mount_parent = os.open('/proc/self/ns/mnt', os.O_RDONLY)
        try:
            result = subprocess.call([
                'unshare', '--user', '--map-root-user', '--net', '--pid', '--fork',
                '--mount', '--propagation', 'private', '--mount-proc', '--kill-child=KILL', '--', sys.executable, '-B',
                str(Path(__file__).resolve()), *sys.argv[1:], '--parent-netns-fd', str(parent),
                '--parent-mntns-fd', str(mount_parent),
            ], pass_fds=(parent, mount_parent))
            sys.exit(result)
        finally:
            os.close(mount_parent)
            os.close(parent)
    # configure_loopback verifies a real namespace descriptor distinct
    # from this one, then closes that descriptor and checks for lo only.
    configure_loopback(options.parent_netns_fd)
    try:
        parent = os.fstat(options.parent_mntns_fd).st_ino
        if (os.readlink(f'/proc/self/fd/{options.parent_mntns_fd}') != f'mnt:[{parent}]'
                or os.stat('/proc/self/ns/mnt').st_ino == parent or os.getpid() != 1):
            raise RuntimeError('requires fresh PID and private mount namespaces')
    finally:
        os.close(options.parent_mntns_fd)
    os.umask(0o077)
    for key in list(os.environ):
        if key.lower().endswith('_proxy') or key.startswith(('RELVO_', 'FAKETIME', 'LD_PRELOAD')):
            del os.environ[key]
    fixture = runpy.run_path(str(Path(__file__).with_name('test-signed-tunnel.py')))['Fixture']
    with tempfile.TemporaryDirectory(prefix='relvo-recovery-') as directory:
        os.environ.update(HOME=directory, TMPDIR=directory, XDG_CONFIG_HOME=directory, NO_PROXY='*',
                          PYTHONDONTWRITEBYTECODE='1')
        recovery = options.case in (
            'certificate-reconnect', 'certificate-expired', 'certificate-capped', 'restore-renewed',
            'certificate-refresh', 'certificate-refresh-reconnect',
        )
        # The independent test Web origin must span the entire exercise;
        # node identities still come from the unmodified panel CA.
        panel = fixture(options, Path(directory), https_days=60 if recovery else 1)
        try:
            if options.case == 'alerts':
                from restore_fixture.alerts import exercise
                exercise(panel)
                return
            if options.case == 'expiry':
                # Product auto-assignment excludes 32768..60999. Choose one
                # candidate via 127.0.0.1:0 in this isolated network namespace
                # and immediately restore its own prior range.
                if os.getpid() != 1:
                    raise RuntimeError('requires a fresh PID namespace')
                port_range = Path('/proc/sys/net/ipv4/ip_local_port_range')
                prior = port_range.read_text()
                try:
                    port_range.write_text('21000 31000\n')
                    panel.user_port = panel.alloc()
                finally:
                    port_range.write_text(prior)
                assert port_range.read_text() == prior
            if options.case == 'certificate' or recovery:
                from restore_fixture.clock import install_clock
                install_clock(panel, options.clock)
            if options.case == 'diag-path':
                from restore_fixture.diag_dns import serve
                panel.dns_answered = serve(Path(directory))
            if recovery:
                from restore_fixture.certificate_replay import trace_control
                trace_control(panel)
            panel.panel()
            cap = 600 if options.case == 'certificate-capped' else None
            ingress = panel.setup_node('ingress', max_offline_secs=cap)
            exit_node = panel.setup_node('egress', max_offline_secs=cap)
            panel.ingress = panel.group('entry', 'ingress', [ingress])
            panel.egress = panel.group('exit', 'egress', [exit_node])
            for node in panel.nodes.values():
                wait_until('initial authenticated session', lambda node=node:
                           process_alive(node['process'], node['name']) and
                           (node['state'] / 'crl-wire.json').is_file())
            if options.case == 'restore':
                from restore_fixture.backup import exercise
            elif options.case == 'restore-crl':
                from restore_fixture.restore_crl import exercise
            elif options.case in ('rule', 'workspace'):
                from restore_fixture.lifecycle import cutoff as exercise
            elif options.case == 'expiry':
                from restore_fixture.lifecycle import expire as exercise
            elif options.case == 'diag-listener':
                from restore_fixture.diag import exercise_listener as exercise
            elif options.case == 'diag-path':
                from restore_fixture.diag import exercise_path as exercise
            elif options.case == 'diag':
                from restore_fixture.diag import exercise
            elif options.case == 'billing':
                from restore_fixture.billing import exercise
            elif options.case == 'restore-renewed':
                from restore_fixture.postrenew import exercise
            elif options.case in ('certificate-refresh', 'certificate-refresh-reconnect'):
                from restore_fixture.certificate_refresh import exercise
            elif recovery:
                from restore_fixture.certificate_replay import exercise
            elif options.case == 'revoke':
                from restore_fixture.certificate import revoke as exercise
            else:
                from restore_fixture.certificate import exercise
            exercise(panel, ingress, exit_node)
        finally:
            panel.close()


if __name__ == '__main__':
    main()
