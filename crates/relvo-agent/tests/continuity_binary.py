#!/usr/bin/env python3
"""Native acceptance for held TCP sessions across signed, per-recipient view changes.

python3 crates/relvo-agent/tests/continuity_binary.py --panel TARGET/debug/relvo-panel --agent TARGET/debug/relvo-agent

Uses only disposable enrolled identities, the public route API, and two real agent
executables inside a private loopback-only network namespace.
"""
import argparse
import contextlib
import importlib.util
import os
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parents[3] / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("signed_tunnel_acceptance", SCRIPTS / "test-signed-tunnel.py")
suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(suite)


class Target:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind((suite.TARGET, 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen()
        self.sock.settimeout(5)

    def close(self):
        self.sock.close()


def exchange(client, backend):
    # Independent unpredictable traffic in both directions on these exact sockets.
    up, down = secrets.token_bytes(4096), secrets.token_bytes(6144)
    client.sendall(up)
    assert suite.Echo.read(backend, len(up)) == up, "existing client failed to reach retained target socket"
    backend.sendall(down)
    assert suite.Echo.read(client, len(down)) == down, "existing target failed to reach retained client"


class Continuity(suite.Fixture):
    def establish(self, stack, port, address=suite.LO):
        client = stack.enter_context(socket.create_connection((address, port), timeout=5))
        client.sendall(b"ready")
        backend = stack.enter_context(self.echo.sock.accept()[0])
        backend.settimeout(5)
        assert suite.Echo.read(backend, 5) == b"ready"
        exchange(client, backend)
        return client, backend

    def run(self):
        self.panel()
        self.echo.close()
        self.echo = Target()
        entry, exit_node = self.setup_node("entry"), self.setup_node("exit")
        self.ingress = self.group("entries", "ingress", [entry])
        self.group("exits", "egress", [exit_node])
        for node in (entry, exit_node):
            suite.wait_until("enrolled control identity received its signed CRL",
                             lambda n=node: suite.process_alive(n["process"], n["name"])
                             and (n["state"] / "crl-wire.json").is_file())
        port_a, port_b = self.user_port, self.alloc()
        self.api.call("PATCH", "/nodes/" + entry["id"], {"port_pool_spec": f"{port_a},{port_b}"})
        a = self.make_route([(exit_node, "tls")], entry)
        self.statuses(a, [entry, exit_node])
        before = {r["node_id"]: r["applied_version"] for r in self.api.call("GET", f"/routes/{a}/status")}
        self.api.call("PATCH", f"/routes/{a}", {"cutoff_mode_override": "hard_cut"})
        self.statuses(a, [entry, exit_node], before)
        with contextlib.ExitStack() as stack:
            held = self.establish(stack, port_a)
            self.user_port = port_b
            b = self.make_route([(exit_node, "wss")], entry)
            self.statuses(b, [entry, exit_node])
            assert {port_a, port_b} <= suite.owned_listeners(entry["process"])
            second = self.establish(stack, port_b)
            exchange(*held)
            suite.emit("PASS: the same TCP socket through a real TLS ingress/egress survived adding a working WSS route")
            # This fixture has only its isolated lo. The kernel requires retiring
            # B's conflicting old descriptor before the new bind, in both directions.
            for address in ("0.0.0.0", suite.LO):
                prior = {r["node_id"]: r["applied_version"] for r in self.api.call("GET", f"/routes/{b}/status")}
                self.api.call("PATCH", f"/routes/{b}", {"listen_ip_override": address})
                self.statuses(b, [entry, exit_node], prior)
                exchange(*held)
                exchange(*second)
                if address == "0.0.0.0":
                    self.establish(stack, port_b, "127.0.0.2")
                else:
                    try:
                        unexpected = socket.create_connection(("127.0.0.2", port_b), timeout=1)
                    except ConnectionRefusedError:
                        pass
                    else:
                        unexpected.close()
                        raise AssertionError("the old wildcard listener remained open")
                    self.establish(stack, port_b)
            suite.emit("PASS: B moved from specific to wildcard and back; both original A and graceful B sessions survived")
            self.delete(b, entry)
            exchange(*held)
            suite.emit("PASS: the same TLS session carried fresh bidirectional bytes after removing the unrelated route")
            self.user_port = port_a
            self.api.call("POST", f"/routes/{a}/suspend")
            self.closed(entry)
            try:
                ended = held[0].recv(1) == b""
            except ConnectionResetError:
                ended = True
            assert ended, "the affected hard-cut stream survived suspension"
            assert suite.process_alive(entry["process"], "entry") and suite.process_alive(exit_node["process"], "exit")
            suite.emit("PASS: suspending the hard-cut route removed the listener and closed its previously held stream")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if not __debug__:
        raise SystemExit("refusing to run with Python assertions disabled")
    for path in (opts.panel, opts.agent):
        if not os.access(path, os.X_OK):
            raise SystemExit("missing native executable: " + str(path))
    if opts.parent_netns_fd is None:
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            return subprocess.call(["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                                    str(Path(__file__).resolve()), *sys.argv[1:],
                                    "--parent-netns-fd", str(parent)], pass_fds=(parent,))
        finally:
            os.close(parent)
    suite.configure_loopback(opts.parent_netns_fd)
    opts.panel, opts.agent = opts.panel.resolve(), opts.agent.resolve()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-continuity-") as directory:
        fixture = Continuity(opts, Path(directory))
        try:
            fixture.run()
        finally:
            fixture.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
