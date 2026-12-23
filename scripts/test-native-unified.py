#!/usr/bin/env python3
"""Execute the verified public carrier on its real Linux architecture.

Optional signed-flow test starts only isolated netns fixtures, verifies both
Agent downloads through their real token gate, then exercises node enrollment
and signed forwarding. No host service or production endpoints are touched.
"""
import argparse
import hashlib
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(exe, *args, expected=None):
    result = subprocess.run([exe, *args], check=True, capture_output=True, text=True, timeout=30)
    if expected is not None:
        assert result.stdout.strip() == expected, result.stdout
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release-dir', type=Path, required=True)
    parser.add_argument('--signed-flow', action='store_true')
    options = parser.parse_args()
    if not __debug__:
        raise SystemExit('native release checks require assertions')
    release = options.release_dir.resolve(strict=True)
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
    version = tomllib.loads((ROOT/'Cargo.toml').read_text())['workspace']['package']['version']
    subprocess.run([sys.executable, '-B', ROOT/'scripts/release-preflight.py', 'verify', '--release-dir', release], check=True, timeout=200)
    with tempfile.TemporaryDirectory(prefix='relvo-native-release-') as temp:
        root = Path(temp)
        with tarfile.open(release/f'relvo-linux-{arch}.tar.gz', 'r:gz') as tar:
            assert tar.getnames() == ['relvo']
            tar.extractall(root, filter='data')
        host = root/'relvo'
        assert host.is_file() and os.access(host, os.X_OK)
        run(host, '--version', expected=f'relvo {version}')
        run(host, 'panel', '--version', expected=f'relvo-panel {version}')
        run(host, 'agent', '--version', expected=f'relvo-agent {version}')
        assert 'relvo panel' in run(host, '--help')
        assert 'service' in run(host, 'panel', '--help')
        assert 'enroll' in run(host, 'agent', '--help')
        exported = root/'agents'
        exported.mkdir()
        run(host, 'panel', 'export-agents', '--output', exported)
        for target in ('amd64', 'arm64'):
            artifact = exported/f'relvo-agent-linux-{target}'
            digest = artifact.with_suffix('.sha256').read_text().strip()
            assert hashlib.sha256(artifact.read_bytes()).hexdigest() == digest
        agent = exported/f'relvo-agent-linux-{arch}'
        agent.chmod(0o755)
        run(agent, '--version', expected=f'relvo-agent {version}')
        panel = root/'relvo-panel'
        os.link(host, panel)
        run(panel, '--version', expected=f'relvo-panel {version}')
        alias = root/'relvo-agent'
        os.link(host, alias)
        run(alias, '--version', expected=f'relvo-agent {version}')
        print(f'PASS {arch}: actual CLI, Panel, Agent, legacy names and both exported payload checksums', flush=True)
        if options.signed_flow:
            subprocess.run([sys.executable, '-B', ROOT/'scripts/test-signed-tunnel.py', '--panel', panel,
                            '--agent', agent, '--embedded-agents', exported], check=True, timeout=240)


if __name__ == '__main__':
    main()
