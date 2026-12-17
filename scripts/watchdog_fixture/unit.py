"""Start only a transient uniquely named agent, inside the caller's isolated netns."""
import configparser
import contextlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess

from signed_tunnel_fixture.local import wait_until

TEMPLATE = Path(__file__).with_name("agent.service")


def props(unit, *properties):
    cmd = ["systemctl", "show", unit, "--property=" + ",".join(properties)]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if result.returncode and values.get("LoadState") != "not-found":
        raise RuntimeError("cannot query temporary service state")
    return values


def absent(unit):
    return props(unit, "LoadState").get("LoadState") == "not-found"


def cleanup(unit):
    if not absent(unit):
        subprocess.run(["systemctl", "stop", unit], check=True, timeout=12)
        wait_until("removal of temporary unit", lambda: absent(unit), 6)


class Service:
    def __init__(self, root, node):
        self.name = "relvo-agent-e2e-" + secrets.token_hex(10)
        self.unit = self.name + ".service"
        self.config = node["config"]
        self.state = node["state"]
        self.binary = self.config.with_name(self.name)
        self.admin = self.config.with_name(f".{self.name}.upgrade")
        self.backup = self.config.with_name(self.name + ".bak")
        self.identity = "relvo-e2e-" + secrets.token_hex(8)
        self.root = root

    @property
    def pid(self):
        return int(props(self.unit, "MainPID").get("MainPID", 0))

    def poll(self):
        return None if self.pid > 1 else 1

    @contextlib.contextmanager
    def running(self):
        # Reserve a private, transient systemd identity until the service
        # and its files have been retired. No account or group is installed.
        reservation = self.identity + ".service"
        assert absent(reservation)
        try:
            subprocess.run(["systemd-run", "--quiet", "--collect", "--unit", reservation,
                            "-p", "DynamicUser=yes", "-p", "PrivateNetwork=yes",
                            "-p", f"User={self.identity}", "-p", f"Group={self.identity}",
                            "/usr/bin/sleep", "180"], check=True, timeout=10)
            def reserved():
                pid = int(props(reservation, "MainPID").get("MainPID", 0))
                if pid > 1:
                    info = Path(f"/proc/{pid}").stat()
                    if info.st_uid == info.st_gid and 61184 <= info.st_uid <= 65519:
                        return info.st_uid
            self.uid = wait_until("transient user", reserved, 4)
            with self._agent():
                yield
        finally:
            self.root.chmod(0o700)
            cleanup(reservation)

    @contextlib.contextmanager
    def _agent(self):
        assert absent(self.unit)
        command = self.prepare()
        try:
            subprocess.run(command, check=True, timeout=10, capture_output=True)
            def launched():
                status = props(self.unit, "MainPID", "ExecMainStatus", "SubState")
                if status.get("SubState") == "auto-restart":
                    raise AssertionError(f"temporary service startup failed {status}")
                pid = int(status.get("MainPID", "0"))
                if pid > 1 and Path(f"/proc/{pid}/exe").samefile(self.binary):
                    return pid
            pid = wait_until("temporary service MainPID", launched)
            policy = props(self.unit, "User", "Group", "ProtectSystem", "ProtectHome", "NoNewPrivileges",
                           "PrivateTmp", "Restart", "RestartUSec", "KillMode", "ReadWritePaths")
            assert policy == dict(User=self.identity, Group=self.identity, ProtectSystem="strict",
                                  ProtectHome="yes", NoNewPrivileges="yes", PrivateTmp="yes",
                                  Restart="on-failure", RestartUSec="2s", KillMode="control-group",
                                  ReadWritePaths=str(self.state)), policy
            assert Path(f"/proc/{pid}/ns/net").samefile("/proc/self/ns/net")
            assert Path(f"/proc/{pid}").stat().st_uid == self.uid
            yield
        finally:
            cleanup(self.unit)

    def prepare(self):
        self.root.chmod(0o711)
        self.config.parent.chmod(0o711)
        os.chown(self.config, 0, self.uid)
        self.config.chmod(0o640)
        for file in [self.state, *self.state.rglob("*")]:
            assert not file.is_symlink()
            os.chown(file, self.uid, self.uid)
        shutil.copyfile(self.root / "original", self.binary)
        self.binary.chmod(0o755)
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.read(TEMPLATE)
        settings = dict(parser["Service"])
        assert settings.pop("ExecStart") == "/usr/local/bin/relvo-agent --config /etc/relvo/agent.toml"
        assert settings["User"] == settings["Group"] == "relvo-agent"
        assert settings["WorkingDirectory"] == settings["ReadWritePaths"] == "/var/lib/relvo/relvo-agent"
        settings.update(DynamicUser="yes", User=self.identity, Group=self.identity, WorkingDirectory=str(self.state),
                        ReadWritePaths=str(self.state), NetworkNamespacePath=f"/proc/{os.getpid()}/ns/net",
                        StandardOutput="null", StandardError="null")
        return ["systemd-run", "--collect", "--unit", self.unit, "--setenv=TOKIO_WORKER_THREADS=2",
                *(f"--property={k}={v}" for k, v in settings.items()), "--", self.binary, "--config", self.config]
