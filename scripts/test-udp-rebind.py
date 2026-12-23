#!/usr/bin/env python3
"""Reproduce and verify same-port UDP retirement with native Panel/Agent.

Build both binaries, then run in a disposable Linux environment:
  python3 scripts/test-udp-rebind.py --panel target/debug/relvo-panel --agent target/debug/relvo-agent

The old direct rule has live UDP sessions. Delete it, create an independent
three-hop TLS/WSS/TLS rule for the same port, and require the ingress to
recover after the bounded graceful drain without a restart or a new port.
"""
import argparse
import contextlib
import os
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

from signed_tunnel_fixture.local import LO, TARGET, configure_loopback, process_alive, wait_until


class UdpEcho:
    def __init__(self, label):
        self.label = label
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((TARGET, 0))
        self.socket.settimeout(.2)
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    @property
    def port(self):
        return self.socket.getsockname()[1]

    def run(self):
        while not self.stop.is_set():
            try:
                payload, peer = self.socket.recvfrom(65536)
                self.socket.sendto(self.label + payload, peer)
            except TimeoutError:
                continue
            except OSError:
                return

    def close(self):
        self.stop.set()
        self.socket.close()
        self.worker.join(timeout=2)


def exchange(client, port, expected):
    for size in (1, 64, 1200, 1400):
        payload = secrets.token_bytes(size)
        client.sendto(payload, (LO, port))
        reply, _ = client.recvfrom(65536)
        assert reply == expected + payload, "wrong target or corrupt datagram"


def run(options, directory):
    fixture_type = runpy.run_path(str(Path(__file__).with_name("test-signed-tunnel.py")))["Fixture"]
    fixture = fixture_type(options, directory)
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(fixture.close)
        old = UdpEcho(b"old:")
        cleanup.callback(old.close)
        new = UdpEcho(b"new:")
        cleanup.callback(new.close)

        fixture.panel()
        ingress, relay_a, relay_b, exit_node = [
            fixture.setup_node(name) for name in ("ingress", "relay-a", "relay-b", "egress")
        ]
        process = ingress["process"]
        fixture.ingress = fixture.group("entry", "ingress", [ingress])
        fixture.group("relays", "relay", [relay_a, relay_b])
        fixture.group("exit", "egress", [exit_node])
        first = fixture.make_route([], ingress, target_port=old.port, protocol="udp")
        fixture.statuses(first, [ingress])
        clients = [cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                   for _ in range(4)]
        for client in clients:
            client.settimeout(3)
            exchange(client, fixture.user_port, b"old:")
        fixture.api.call("DELETE", f"/routes/{first}", status=204)
        time.sleep(1)
        path = [(relay_a, "tls"), (relay_b, "wss"), (exit_node, "tls")]
        second = fixture.make_route(path, ingress, target_port=new.port, protocol="udp")
        assert first != second
        started = time.monotonic()
        expected_nodes = {n["id"] for n in (ingress, relay_a, relay_b, exit_node)}

        def synced():
            assert process_alive(process, "ingress"), "ingress exited during retry"
            rows = fixture.api.call("GET", f"/routes/{second}/status")
            return expected_nodes <= {r["node_id"] for r in rows if r["state"] == "synced"}

        # Direct UDP retirement has a 30-second upper bound. Require the
        # actual status recovery and same-port forwarding without restart.
        wait_until("new UUID synced after retiring prior UDP", synced, seconds=45)
        assert ingress["process"] is process
        for client in clients:
            exchange(client, fixture.user_port, b"new:")
        print(f"PASS: new UUID same UDP port synced in {time.monotonic()-started:.1f}s; "
              "same ingress process, 16/16 correct datagrams via TLS/WSS/TLS", flush=True)
        fixture.api.call("DELETE", f"/routes/{second}", status=204)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", required=True, type=Path)
    parser.add_argument("--agent", required=True, type=Path)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not __debug__:
        raise SystemExit("refusing to run with assertions disabled")
    if options.parent_netns_fd is None:
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            sys.exit(subprocess.call(
                ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                 "-B", str(Path(__file__).resolve()), *sys.argv[1:], "--parent-netns-fd",
                 str(parent)], pass_fds=(parent,)))
        finally:
            os.close(parent)
    configure_loopback(options.parent_netns_fd)
    options.panel, options.agent = options.panel.resolve(), options.agent.resolve()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-udp-rebind-") as temporary:
        run(options, Path(temporary))


if __name__ == "__main__":
    main()
