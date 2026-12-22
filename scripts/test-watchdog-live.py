#!/usr/bin/env python3
"""Test signed upgrades, watchdog recovery and live forwarding on Linux.

Use Python 3.11+ with user, PID and network namespaces. Supply native
relvo-agent and relvo-panel binaries. Build the helper executable with
cargo test --locked -p relvo-agent --test watchdog_live --no-run.
No host service manager, release keys, or external endpoints are used.
"""
import argparse
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from signed_tunnel_fixture.local import LO, configure_loopback, owned_listeners, process_alive, wait_until

SCRIPTS = Path(__file__).resolve().parent
Fixture = runpy.run_path(str(SCRIPTS / "test-signed-tunnel.py"))["Fixture"]
CANDIDATE = SCRIPTS.parent / "crates/relvo-agent/tests/watchdog_live/candidate.rs"


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").digest()


def wait_child(pid, seconds):
    def exited():
        found, status = os.waitpid(pid, os.WNOHANG)
        if found:
            assert found == pid and os.waitstatus_to_exitcode(status) == 0, "watchdog process failed"
            return True
    wait_until("independent watchdog process", exited, seconds=seconds)


class Restored:
    """Child of setsid watchdog, reparented to the isolated namespace's PID 1."""

    def __init__(self, pid):
        self.pid = pid

    def poll(self):
        found, status = os.waitpid(self.pid, os.WNOHANG)
        return os.waitstatus_to_exitcode(status) if found else None


def refused(port):
    try:
        with socket.create_connection((LO, port), .15):
            return False
    except ConnectionRefusedError:
        return True


def isolated_launcher(root, launcher, env):
    if Path("/sbin/procd").exists():
        raise RuntimeError("refusing a host with absolute procd control paths")
    tools = root / "tools"
    tools.mkdir()
    scripts = {
        "systemd-run": 'shift 2; /bin/sleep 0.25; exec /usr/bin/setsid "$@"',
        "start-stop-daemon": ('pidfile=$5; exe=$7; shift 8; '
                              '(/bin/sleep 0.25; exec /usr/bin/setsid "$exe" "$@") & echo $! > "$pidfile"'),
        "systemctl": "exit 9",
        "rc-service": "exit 9",
    }
    for name, body in scripts.items():
        tool = tools / name
        tool.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        tool.chmod(0o700)
    env.update(PATH=str(tools), RELVO_FIXTURE_LAUNCH=launcher)


def observe(f, ingress, env):
    root = ingress["config"].parent
    state = ingress["state"]
    agent = root / "relvo-agent"
    snapshot = state / "snapshot.wal"
    ack = state / "healthy_ack.watchdog-live"
    backup = root / "relvo-agent.bak"
    ready = root / "ready"
    result = root / "result"
    assert snapshot.stat().st_size > 0
    identity = digest(agent), digest(snapshot), agent.stat().st_ino
    env["RELVO_FIXTURE_NETNS"] = os.readlink("/proc/self/ns/net")
    # Seed a well-formed but stale success file. The updater and watchdog
    # must still observe a fresh service start for this replacement.
    ack.write_text("watchdog-live\n99.0.0\n")
    native = f.options.case not in {"panic", "service-only"}
    if f.options.launcher:
        isolated_launcher(root, f.options.launcher, env)
    if native:
        env["RELVO_FIXTURE_NATIVE"] = "1"
    if f.options.case == "disconnected":
        env["RELVO_FIXTURE_DISCONNECTED"] = "1"
    assert f.echo.probe(f.user_port)
    before = time.monotonic()
    with (root / "upgrade.log").open("wb") as log:
        installer = subprocess.Popen([f.options.helper, "--ignored", "--exact", "install::signed_install"],
                                     cwd=root, env=env, stdout=log, stderr=log, start_new_session=True)
        f.children.children.append(installer)
        wait_until("signed update atomic swap", lambda: process_alive(installer, "installer") and
                   (root / "swapped").exists(), seconds=40)
        watchdog = int(ready.read_text())
        session = installer.pid if f.options.launcher == "procd" else watchdog
        assert os.getsid(watchdog) == session
        assert os.getsid(installer.pid) != watchdog
        assert backup.stat().st_ino == identity[2] and agent.stat().st_ino != identity[2]
        assert digest(agent) == digest(root / "candidate")
        # Stop the old daemon only after the swap, exactly at the restart hook.
        assert f.echo.probe(f.user_port), "old inode stopped forwarding before restart"
        start = time.monotonic()
        f.children.stop(ingress["process"])
        assert refused(f.user_port)
        if f.options.case == "bind-failure":
            conflict = socket.socket()
            conflict.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            conflict.bind((LO, f.user_port))
            conflict.listen()
        if f.options.case.startswith("wal-"):
            snapshot.rename(root / "original.wal")
            if f.options.case == "wal-failure":
                snapshot.write_bytes(b"invalid snapshot frame" * 100)
            elif f.options.case == "wal-empty":
                snapshot.touch()
        (root / "stopped").touch()
        assert installer.wait(timeout=8) == 0, "candidate did not fail as expected"
        session = installer.pid if f.options.launcher == "procd" else watchdog
        assert os.getsid(watchdog) == session, "watchdog did not survive installer"
        if native:
            pid = int((root / "candidate.pid").read_text())
            if f.options.case in {"healthy", "disconnected"}:
                wait_until("new agent's own listener", lambda: f.user_port in owned_listeners(Restored(pid)))
                wait_until("new agent TCP traffic", lambda: f.echo.probe(f.user_port))
                # A working data plane alone must not clear the backup.
                time.sleep(4)
                assert digest(snapshot) == identity[1] and f.echo.probe(f.user_port)
                assert not ack.exists() and backup.exists()
                if f.options.case == "healthy":
                    f.panel_process.send_signal(signal.SIGCONT)
                else:
                    wait_until("disconnected candidate rollback",
                               lambda: agent.stat().st_ino == identity[2], seconds=25)
                    assert not ack.exists() and f.echo.probe(f.user_port)
                    os.kill(pid, signal.SIGTERM)
                    wait_child(pid, 4)
                    (root / "candidate.stopped").touch()
            else:
                # Keep the failure observable past the normal 3 second
                # stability interval, with both binary probes still usable.
                time.sleep(6)
                assert not ack.exists() and backup.exists()
                retired, _ = os.waitpid(pid, os.WNOHANG)
                if not retired:
                    assert f.user_port not in owned_listeners(Restored(pid))
                    os.kill(pid, signal.SIGTERM)
                    os.waitpid(pid, 0)
                if f.options.case == "bind-failure":
                    conflict.close()
                else:
                    (root / "original.wal").replace(snapshot)
        else:
            assert refused(f.user_port)
        print(f"PASS signed update case={f.options.case}, installer exited, independent watchdog alive", flush=True)

    wait_child(watchdog, 50)
    if f.options.launcher:
        assert not result.exists() and ack.is_file()
        print(f"PASS real staged CLI exec, launcher={f.options.launcher}", flush=True)
        decision, decision_ms = "Healthy", "unmeasured"
    else:
        decision, decision_ms, _ = result.read_text().split()
    if f.options.case == "healthy":
        assert decision == "Healthy" and ack.exists() and not backup.exists()
        assert os.path.samefile(f"/proc/{pid}/exe", agent) and agent.stat().st_ino != identity[2]
        assert snapshot.stat().st_size > 0 and f.echo.probe(f.user_port)
        print(f"PASS healthy replacement ack_ms={decision_ms}, authenticated reconnect, signed route serving", flush=True)
        os.kill(pid, signal.SIGTERM)
        wait_child(pid, 8)
        return 0
    if decision != "RolledBack":
        assert decision == "Healthy" and ack.exists() and not backup.exists() and refused(f.user_port)
        print(f"FAIL service exited but the probes succeeded, healthy ack at {decision_ms} ms, "
              "backup removed and forwarding unavailable", flush=True)
        return 1
    assert not ack.exists() and not backup.exists()
    agent_pid = int((root / "restored.pid").read_text())
    assert os.getsid(agent_pid) == watchdog
    try:
        wait_until("signed WAL replay and TCP forwarding", lambda: f.echo.probe(f.user_port), seconds=8)
        recovered = time.monotonic()
        assert os.path.samefile(f"/proc/{agent_pid}/exe", agent)
        assert f.user_port in owned_listeners(Restored(agent_pid))
        assert (digest(agent), digest(snapshot), agent.stat().st_ino) == identity
        assert all(f.echo.probe(f.user_port) for _ in range(2))
        assert "T" in Path(f"/proc/{f.panel_process.pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        elapsed = recovered - start
        print(f"PASS rollback_ms={decision_ms} restored original inode, unchanged signed WAL, "
              "panel paused, 3 TCP challenges verified", flush=True)
        print(f"{'PASS' if elapsed <= 30 else 'FAIL'} outage_upper_ms={elapsed * 1000:.1f} "
              f"including_staging_ms={(recovered - before) * 1000:.1f} limit_ms=30000", flush=True)
        return int(elapsed > 30)
    finally:
        os.kill(agent_pid, signal.SIGTERM)
        wait_child(agent_pid, 8)


def run(options, root):
    ingress = root / "ingress"
    ingress.mkdir()
    community = options.agent
    shutil.copyfile(options.ingress_agent or community, ingress / "relvo-agent")
    options.agent = ingress / "relvo-agent"
    options.agent.chmod(0o700)
    if options.case not in {"panic", "service-only"}:
        shutil.copyfile(options.agent, ingress / "candidate")
    else:
        subprocess.run(["rustc", "--edition", "2024", CANDIDATE, "-o", ingress / "candidate"],
                       check=True, timeout=60)
    fixture = Fixture(options, root)
    try:
        fixture.panel()
        entry = fixture.setup_node("ingress")
        # The enrollment subcommand is available in the community CLI.
        options.agent = community
        exit_node = fixture.setup_node("egress")
        fixture.ingress = fixture.group("entries", "ingress", [entry])
        fixture.group("exits", "egress", [exit_node])
        for node in (entry, exit_node):
            wait_until("panel-signed CRL", lambda: (node["state"] / "crl-wire.json").is_file())
        hops = [(exit_node, "tls")]
        fixture.verify(fixture.make_route(hops, entry), entry, hops)
        fixture.panel_process.send_signal(signal.SIGSTOP)
        try:
            env = {k: v for k, v in fixture.children.environment().items()
                   if not k.startswith("RELVO_FIXTURE_")}
            if options.case == "service-only":
                env["RELVO_FIXTURE_SERVICE_ONLY"] = "1"
            return observe(fixture, entry, env)
        finally:
            fixture.panel_process.send_signal(signal.SIGCONT)
    finally:
        fixture.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("agent", "panel", "helper"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(strict=True), required=True)
    parser.add_argument("--ingress-agent", type=lambda s: Path(s).resolve(strict=True),
                        help="use this native agent for the ingress and its healthy replacement")
    parser.add_argument("--case", default="service-only",
                        choices=["panic", "service-only", "healthy", "disconnected", "bind-failure", "wal-failure",
                                 "wal-empty", "wal-lost"])
    parser.add_argument("--launcher", choices=["systemd", "openrc", "procd"],
                        help="run the actual staged watchdog with isolated launcher stand-ins")
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.launcher and options.case != "healthy":
        parser.error("--launcher requires the healthy native replacement")
    if not __debug__:
        raise SystemExit("assertions must be enabled")
    if options.parent_netns_fd is None:
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            return subprocess.call(["unshare", "--user", "--map-root-user", "--net", "--pid", "--fork",
                                    "--mount-proc", "--kill-child=KILL", "--", sys.executable, "-B",
                                    str(Path(__file__).resolve()), *sys.argv[1:],
                                    "--parent-netns-fd", str(parent)], pass_fds=(parent,), timeout=180)
        finally:
            os.close(parent)
    configure_loopback(options.parent_netns_fd)
    if os.getpid() != 1:
        raise SystemExit("private PID namespace required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-watchdog-") as tmp:
        return run(options, Path(tmp))


if __name__ == "__main__":
    sys.exit(main())
