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
    parser.add_argument('--case', choices=['restore', 'billing', 'rule', 'workspace', 'expiry', 'diag', 'certificate', 'revoke'], required=True)
    parser.add_argument('--clock', type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument('--parent-netns-fd', type=int, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not __debug__:
        parser.error('enable Python assertions')
    if options.parent_netns_fd is None:
        parent = os.open('/proc/self/ns/net', os.O_RDONLY)
        try:
            result = subprocess.call([
                'unshare', '--user', '--map-root-user', '--net', '--pid', '--fork',
                '--mount-proc', '--kill-child=KILL', '--', sys.executable, '-B',
                str(Path(__file__).resolve()), *sys.argv[1:], '--parent-netns-fd', str(parent),
            ], pass_fds=(parent,))
            sys.exit(result)
        finally:
            os.close(parent)
    # configure_loopback verifies a real namespace descriptor distinct
    # from this one, then closes that descriptor and checks for lo only.
    configure_loopback(options.parent_netns_fd)
    os.umask(0o077)
    for key in list(os.environ):
        if key.lower().endswith('_proxy') or key.startswith(('RELVO_', 'FAKETIME', 'LD_PRELOAD')):
            del os.environ[key]
    fixture = runpy.run_path(str(Path(__file__).with_name('test-signed-tunnel.py')))['Fixture']
    with tempfile.TemporaryDirectory(prefix='relvo-recovery-') as directory:
        os.environ.update(HOME=directory, TMPDIR=directory, XDG_CONFIG_HOME=directory, NO_PROXY='*',
                          PYTHONDONTWRITEBYTECODE='1')
        panel = fixture(options, Path(directory))
        try:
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
            if options.case == 'certificate':
                from restore_fixture.clock import install_clock
                install_clock(panel, options.clock)
            panel.panel()
            ingress = panel.setup_node('ingress')
            exit_node = panel.setup_node('egress')
            panel.ingress = panel.group('entry', 'ingress', [ingress])
            panel.egress = panel.group('exit', 'egress', [exit_node])
            for node in panel.nodes.values():
                wait_until('initial authenticated session', lambda node=node:
                           process_alive(node['process'], node['name']) and
                           (node['state'] / 'crl-wire.json').is_file())
            if options.case == 'restore':
                from restore_fixture.backup import exercise
            elif options.case in ('rule', 'workspace'):
                from restore_fixture.lifecycle import cutoff as exercise
            elif options.case == 'expiry':
                from restore_fixture.lifecycle import expire as exercise
            elif options.case == 'diag':
                from restore_fixture.diag import exercise
            elif options.case == 'billing':
                from restore_fixture.billing import exercise
            elif options.case == 'revoke':
                from restore_fixture.certificate import revoke as exercise
            else:
                from restore_fixture.certificate import exercise
            exercise(panel, ingress, exit_node)
        finally:
            panel.close()


if __name__ == '__main__':
    main()
