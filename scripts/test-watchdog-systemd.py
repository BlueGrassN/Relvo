#!/usr/bin/env python3
"""Test watchdog recovery under systemd as root with Python 3.12+.

Use a dedicated CARGO_TARGET_DIR. This test generates a temporary publisher,
builds the installed agent against its public key and runs both replacements
through the actual 'service upgrade' command.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import subprocess
import tempfile
import time

from signed_tunnel_fixture.local import configure_loopback, owned_listeners, wait_until
from watchdog_fixture.signed import build, digest, signed_task
from watchdog_fixture.unit import Service, absent, cleanup, props

Fixture = runpy.run_path(str(Path(__file__).with_name("test-signed-tunnel.py")))["Fixture"]


def assert_rejections(service, task, package, argv):
    old = service.binary.stat().st_ino
    before = service.pid
    unprivileged = dict(user=service.uid, group=service.uid, extra_groups=[])

    def denied(command, message, **kwargs):
        result = subprocess.run(command, capture_output=True, timeout=5, **kwargs)
        assert result.returncode == 1 and message in result.stderr, "incorrect preflight refusal"
        assert not service.backup.exists() and not service.admin.exists()
        assert service.pid == before and service.binary.stat().st_ino == old

    denied(argv, b"as root", **unprivileged)
    original = task.read_bytes()
    task.write_bytes(original.replace(b"/upgrade", b"/invalid", 1))
    denied(argv, b"invalid ed25519 signature")
    task.write_bytes(original)
    link = package.with_name("linked")
    link.symlink_to(package)
    denied([*argv[:-1], link], b"root-owned")
    task.chmod(0o666)
    try:
        denied(argv, b"root-owned")
    finally:
        task.chmod(0o600)
    wrong_config = package.with_name("wrong.toml")
    wrong_config.write_bytes(service.config.read_bytes())
    wrong = subprocess.run([*argv[:4], wrong_config, *argv[5:]], capture_output=True, timeout=5)
    assert wrong.returncode == 1 and b"does not match this executable" in wrong.stderr
    assert service.pid == before and service.binary.stat().st_ino == old
    assert not service.backup.exists() and not (service.admin / "upgrade-seen.txt").exists()


def scope_witness(scope, service):
    status = props(scope, "LoadState", "ControlGroup", "ActiveState")
    if status.get("ActiveState") != "active" or not status.get("ControlGroup"):
        return False
    path = Path("/sys/fs/cgroup") / status["ControlGroup"].lstrip("/") / "cgroup.procs"
    for pid in path.read_text().splitlines():
        exe = Path(f"/proc/{pid}/exe")
        try:
            if exe.samefile(service.binary) and b"watch-upgrade\0" in Path(f"/proc/{pid}/cmdline").read_bytes():
                return int(pid)
        except FileNotFoundError:
            continue
    return False


def run_case(fixture, service, case):
    root = fixture.root
    task_id = "e2e-" + secrets.token_hex(12)
    scope = f"relvo-watchdog-{task_id}.scope"
    assert absent(scope)
    package, task = root / case, root / "task.pb"
    wire, version = signed_task(root, fixture.api.origin, task_id, case)
    task.write_bytes(wire)
    ack = service.admin / f"healthy_ack.{task_id}"
    original = service.binary.stat().st_ino, digest(service.binary)
    original_pid = service.pid
    snapshot = service.state / "snapshot.wal"
    wal = digest(snapshot)
    assert snapshot.stat().st_size > 0
    argv = [service.binary, "service", "upgrade", "--config", service.config, "--task", task, "--package", package]
    if case == "crash":
        assert_rejections(service, task, package, argv)
    # Even a syntactically correct service-account ack must not count.
    (service.state / ack.name).write_text(f"{task_id}\n{version}\n")
    os.chown(service.state / ack.name, service.uid, service.uid)
    assert fixture.echo.probe(fixture.user_port)
    start = time.monotonic()
    installer = None
    with (root / "installer.log").open("wb") as log:
        try:
            installer = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            def swapped():
                if installer.poll() is not None:
                    raise AssertionError("upgrade ended before the atomic swap")
                return service.binary.stat().st_ino != original[0]
            wait_until("atomic signed replacement", swapped, 35)
            assert service.backup.stat().st_ino == original[0]
            assert digest(service.binary) == digest(package)
            candidate = service.binary.stat().st_ino
            watchdog = wait_until("production watchdog in its own scope", lambda: scope_witness(scope, service), 2)
            assert not ack.exists()
            if case == "crash":
                transitions = []
                def panic_seen():
                    status = props(service.unit, "ExecMainStatus", "ActiveState", "SubState", "Result", "NRestarts")
                    if not transitions or transitions[-1] != status:
                        transitions.append(status)
                    return status.get("ExecMainStatus") == "101"
                try:
                    wait_until("candidate startup panic", panic_seen, 15)
                except AssertionError:
                    print(transitions, flush=True)
                    print([line for line in (root / "installer.log").read_text().splitlines()
                           if line.startswith(("signed service upgrade", "watchdog"))], flush=True)
                    raise
                assert not Path(f"/proc/{original_pid}").exists()
                installer.kill()
                assert installer.wait(timeout=3) == -signal.SIGKILL
                assert scope_witness(scope, service) == watchdog
                wait_until("systemd automatic retry", lambda: int(props(
                    service.unit, "NRestarts")["NRestarts"]) >= 1, 6)
                assert service.backup.exists() and not ack.exists()
                wait_until("automatic restoration of old file",
                           lambda: service.binary.stat().st_ino == original[0], seconds=27)
            def serving():
                pid = service.pid
                if pid <= 1 or pid == original_pid:
                    return False
                return (service.binary.samefile(f"/proc/{pid}/exe") and
                        fixture.echo.probe(fixture.user_port))
            wait_until("signed TCP forwarding after restart", serving, seconds=18)
            restored_ms = round((time.monotonic() - start) * 1000, 1)
            assert restored_ms <= 30_000, f"outage upper bound missed: {restored_ms} ms"
            if case == "healthy":
                assert installer.wait(timeout=30) == 0
            wait_until("watchdog scope has exited", lambda: absent(scope), 6)
            decision_ms = round((time.monotonic() - start) * 1000, 1)
            if case == "crash":
                assert not ack.exists() and (service.binary.stat().st_ino, digest(service.binary)) == original
                assert b"watchdog: rolled back" in (root / "installer.log").read_bytes()
            else:
                assert ack.read_text() == f"{task_id}\n{version}\n"
                assert service.binary.stat().st_ino == candidate
                assert digest(service.binary) == digest(package) != original[1]
            assert not service.backup.exists() and digest(snapshot) == wal
            running = service.pid
            assert running > 1 and running != original_pid
            assert service.binary.samefile(f"/proc/{running}/exe")
            assert fixture.user_port in owned_listeners(service)
            assert all(fixture.echo.probe(fixture.user_port) for _ in range(2))
            assert fixture.panel_process.poll() is None
            assert Path(f"/proc/{fixture.panel_process.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "T"
            rejected = subprocess.run(argv, capture_output=True, timeout=6)
            assert rejected.returncode == 1 and b"task validation failed" in rejected.stderr
            assert service.pid == running and not service.backup.exists()
            assert service.admin.stat().st_uid == 0 and service.admin.stat().st_mode & 0o777 == 0o700
            result = dict(case=case, serving_ms_upper_bound=restored_ms, scope_done_ms_upper_bound=decision_ms,
                          original_restored=case == "crash", candidate_kept=case == "healthy",
                          signed_wal_unchanged=True, independent_scope=True, panel_paused=True,
                          installer_killed=case == "crash", tcp_probes=3, replay_rejected=True)
            print(json.dumps(result), flush=True)
            return result
        finally:
            if installer is not None and installer.poll() is None:
                installer.kill()
                installer.wait(timeout=5)
            cleanup(scope)


def run(root, panel):
    fixture = Fixture(argparse.Namespace(panel=panel, agent=root / "original"), root)
    try:
        fixture.panel()
        entry = fixture.setup_node("ingress")
        exit_node = fixture.setup_node("egress")
        fixture.ingress = fixture.group("entries", "ingress", [entry])
        fixture.group("exits", "egress", [exit_node])
        for node in (entry, exit_node):
            wait_until("signed CRL", lambda: (node["state"] / "crl-wire.json").is_file())
        hops = [(exit_node, "tls")]
        fixture.verify(fixture.make_route(hops, entry), entry, hops)
        fixture.panel_process.send_signal(signal.SIGSTOP)
        try:
            fixture.children.stop(entry["process"])
            service = Service(root, entry)
            with service.running():
                wait_until("real systemd ingress", lambda: fixture.echo.probe(fixture.user_port))
                assert fixture.user_port in owned_listeners(service)
                cases = [run_case(fixture, service, case) for case in ("crash", "healthy")]
        finally:
            fixture.panel_process.send_signal(signal.SIGCONT)
    finally:
        fixture.close()
    return dict(test="E2E-26", manager=subprocess.check_output(
        ["systemctl", "--version"], timeout=4, text=True).splitlines()[0],
        service=dict(non_root=True, protect_system="strict", kill_mode="control-group",
                     restart="on-failure", restart_sec=2), temporary_units_removed=True,
        config_mismatch_rejected=True, signature_tamper_rejected=True, unprivileged_refused=True, unsafe_inputs_rejected=True,
        temporary_release_key=True, tcp_request_bytes=32768, tcp_reply_bytes=48441,
        recovery_limit_ms=30000, cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    options = parser.parse_args()
    if not __debug__ or os.geteuid() != 0 or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise SystemExit("requires Python assertions, local root and systemd PID 1")
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt

    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, interrupted)
    os.umask(0o077)
    parent = os.open("/proc/self/ns/net", os.O_RDONLY)
    os.unshare(os.CLONE_NEWNET)
    configure_loopback(parent)
    with tempfile.TemporaryDirectory(prefix="relvo-watchdog-", dir="/var/cache") as temp:
        root = Path(temp)
        evidence = run(root, build(root))
    options.evidence.write_text(json.dumps(evidence, indent=2) + "\n")


if __name__ == "__main__":
    main()
