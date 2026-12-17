#!/usr/bin/env python3
"""Exercise a real enrolled Agent's signed snapshot replay in a private netns."""

import hashlib
import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[4] / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("signed_fixture", SCRIPTS / "test-signed-tunnel.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def varint(data, pos):
    value = 0
    for shift in range(0, 64, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise AssertionError("invalid protobuf integer")


def versions(data):
    """Inspect the two public generation numbers without parsing any rule fields."""
    pos = 0
    fields = {}
    while pos < len(data):
        tag, pos = varint(data, pos)
        value, pos = varint(data, pos)
        if tag & 7 == 2:
            pos += value
        else:
            assert tag & 7 == 0
            fields[tag >> 3] = value
    assert pos == len(data)
    return fields.get(2, 0), fields.get(3, 0)


def frames(path):
    with path.open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    assert len(data) <= 1024 * 1024, "unexpected test WAL length"
    result = []
    while data:
        length = int.from_bytes(data[:4], "big")
        body, digest = data[4:4 + length], data[4 + length:20 + length]
        assert hashlib.sha256(body).digest()[:16] == digest
        result.append(((body[0], *versions(body[1:])), data[:20 + length]))
        data = data[20 + length:]
    return result


class Recovery(fixture.Fixture):
    def initial_chain(self, name):
        # Join an existing unpinned route with one membership mutation, so
        # this new node's first signed delta contains a real forwarding rule.
        node = self.setup_node(name)
        state = node["state"]
        path = state / "snapshot.wal"
        fixture.wait_until("initial signed full and CRL", lambda: path.exists() and
                           (state / "crl-wire.json").is_file())
        assert [meta for meta, _ in frames(path)] == [(1, 0, 0)]
        self.members(self.ingress, [node])
        fixture.wait_until("active rule on replacement member",
                           lambda: self.user_port in fixture.owned_listeners(node["process"])
                           and self.echo.probe(self.user_port))
        self.children.stop(node["process"])
        log = frames(path)
        layout = [meta for meta, _ in log]
        assert layout == [(1, 0, 0), (2, 0, 1)], layout
        fixture.emit("PASS zero baseline and first signed delta persisted in order")

        return node, path, log

    def run(self):
        self.panel()
        prior = self.setup_node("prior")
        self.ingress = self.group("entries", "ingress", [prior])
        route = self.make_route([], None)
        self.verify(route, prior, [])
        self.children.stop(prior["process"])
        node, path, log = self.initial_chain("snapshot")
        self.panel_process.send_signal(signal.SIGSTOP)
        try:
            for count in [1, 2]:
                start = time.monotonic()
                p = self.start_node(node)
                fixture.wait_until("offline replay of signed full plus delta",
                                   lambda: fixture.process_alive(p, "restart")
                                   and self.user_port in fixture.owned_listeners(p)
                                   and self.echo.probe(self.user_port))
                assert frames(path) == log
                fixture.emit(f"PASS offline restart {count} served echo in {(time.monotonic() - start) * 1000:.0f} ms")
                if count == 1:
                    self.children.stop(p)
        finally:
            self.panel_process.send_signal(signal.SIGCONT)
        self.delete(route, node)
        fixture.emit("PASS original registered identity applied subsequent panel deletion")

        # A different enrollment missed a deletion while offline. Restart the
        # panel as well, forcing it to re-read its durable generation floor.
        route = self.make_route([], None)
        self.verify(route, node, [])
        self.children.stop(node["process"])
        later, path, _ = self.initial_chain("later")
        self.api.call("DELETE", f"/routes/{route}", status=204)
        self.children.stop(self.panel_process)
        self.restart_panel()
        p = self.start_node(later)

        def refreshed():
            return (fixture.process_alive(p, "restart")
                    and [meta for meta, _ in frames(path)] == [(1, 2, 0)]
                    and self.user_port not in fixture.owned_listeners(p))

        fixture.wait_until("newer signed full after simultaneous restarts", refreshed)
        route = self.make_route([], None)
        self.verify(route, later, [])
        self.delete(route, later)
        fixture.emit("PASS restarted panel recovered version 2 and withdrew the removed ingress")


def main():
    if not __debug__:
        raise SystemExit("requires Python assertions")
    options = fixture.args()
    if options.parent_netns_fd is None:
        fd = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            return subprocess.call(["unshare", "--user", "--map-root-user", "--net", "--",
                                    sys.executable, "-B", str(Path(__file__).resolve()),
                                    *sys.argv[1:], "--parent-netns-fd", str(fd)], pass_fds=(fd,))
        finally:
            os.close(fd)
    fixture.configure_loopback(options.parent_netns_fd)
    options.panel, options.agent = options.panel.resolve(), options.agent.resolve()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-snapshot-") as tmp:
        test = Recovery(options, Path(tmp))
        try:
            test.run()
        finally:
            test.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
