#!/usr/bin/env python3
"""Verify production CLI failure reporting with no access to host init tools.

Both PID and network namespaces are private. The namespace's PID 1 is a
temporary Python interpreter named systemd, and the entire command search
path contains one local stub. No service or host configuration is touched.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def exercise(root, binary, name, timeout):
    directory = root / name
    directory.mkdir()
    current = directory / "agent"
    backup = directory / "agent.bak"
    ack = directory / "healthy_ack.check"
    config = directory / "agent.toml"
    shutil.copy(binary, current)
    config.write_text('[identity]\nstate_dir = "."\n')
    argv = [current, "--relvo-watchdog", "check", ack, backup, current, "unhealthy-test", "1", config]
    env = {"PATH": str(root / "tools"), "TOKIO_WORKER_THREADS": "2"}
    missing = subprocess.run(argv, cwd=directory, env=env, capture_output=True, timeout=5)
    assert missing.returncode == 3 and b"backup is missing" in missing.stderr
    assert b"rolled back" not in missing.stderr and not (directory / "called").exists()
    print(f"PASS {name}, missing backup reported without restart", flush=True)
    # Use a distinct old inode. The expected version never matches. Let
    # the real production timeout and restore path reach the init stub.
    shutil.copy(binary, backup)
    previous = backup.stat().st_ino
    if timeout:
        (directory / "stall").touch()
    started = time.monotonic()
    # Act as the isolated launch parent in the normal startup exchange.
    metadata = current.stat()
    key = hashlib.sha256(b"relvo-watchdog-start-v1\0")
    for number in (metadata.st_dev, metadata.st_ino):
        key.update(number.to_bytes(8, "big"))
    for argument in argv[1:]:
        value = os.fsencode(argument)
        key.update(len(value).to_bytes(8, "big"))
        key.update(value)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(b"\0" + key.digest())
        listener.listen(1)
        listener.settimeout(5)
        child = subprocess.Popen(argv, env=env, cwd=directory,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with listener.accept()[0] as channel:
            channel.sendall(b"N")
    return name, directory, previous, child, started


def run(options, root):
    if os.getpid() != 1 or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise RuntimeError("missing isolated PID-1 test interpreter")
    if os.stat("/proc/self/ns/net").st_ino == options.parent_net:
        raise RuntimeError("network namespace was not isolated")
    tools = root / "tools"
    tools.mkdir()
    command = tools / "systemctl"
    command.write_text('#!/bin/sh\nset -eu\n[ "$1" = restart ] && [ "$2" = relvo-agent ] || exit 7\n'
                       'echo invoked > called\nif [ -f stall ]; then exec /bin/sleep 12; fi\nexit 9\n')
    command.chmod(0o700)
    attempts = [exercise(root, options.agent, "agent", False)]
    if options.other:
        attempts.append(exercise(root, options.other, "alternate", True))
    for name, directory, previous, child, started in attempts:
        _, errors = child.communicate(timeout=31)
        elapsed = time.monotonic() - started
        assert child.returncode == 3 and b"service restart failed" in errors
        assert b"rolled back" not in errors
        assert (directory / "called").is_file()
        assert (directory / "agent").stat().st_ino == previous
        assert not (directory / "agent.bak").exists()
        assert elapsed < 30, "restart was not bounded"
        print(f"PASS {name}, seven arguments, old inode restored, restart failure reported "
              f"after {elapsed:.3f} seconds", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--other", type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--parent-net", type=int, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not __debug__:
        raise SystemExit("requires Python assertions")
    if options.parent_net is not None:
        return run(options, Path(sys.executable).parent)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchdog-recovery-") as temp:
        interpreter = Path(temp) / "systemd"
        shutil.copy(sys.executable, interpreter)
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--pid", "--fork",
                        "--mount-proc", "--kill-child=KILL", "--", interpreter, "-B",
                        Path(__file__).resolve(), *sys.argv[1:], "--parent-net",
                        str(os.stat("/proc/self/ns/net").st_ino)], check=True, timeout=55)


if __name__ == "__main__":
    main()
