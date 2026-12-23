#!/usr/bin/env python3
"""Verify operator tunnel concurrency using actual panel/agent binaries.

Build the binaries, then run:
  python3 scripts/test-tunnel-capacity.py --panel TARGET/debug/relvo-panel --agent TARGET/debug/relvo-agent

Only isolated loopback traffic and independently enrolled test identities.
"""
import argparse
import contextlib
import os
from pathlib import Path
import runpy
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time

from signed_tunnel_fixture.local import LO, TARGET, configure_loopback, wait_until, owned_listeners


def echo_connections(server, stop, accepted):
    with selectors.DefaultSelector() as selector:
        selector.register(server, selectors.EVENT_READ)
        while not stop.is_set():
            for key, _ in selector.select(0.05):
                if key.fileobj is server:
                    peer, _ = server.accept()
                    peer.setblocking(False)
                    accepted.append(peer)
                    selector.register(peer, selectors.EVENT_READ)
                else:
                    peer = key.fileobj
                    try:
                        data = peer.recv(65536)
                        if data:
                            peer.sendall(data)
                            continue
                    except OSError:
                        pass
                    selector.unregister(peer)
                    peer.close()


def probe(port, token):
    with socket.create_connection((LO, port), timeout=4) as client:
        client.sendall(token)
        assert client.recv(len(token), socket.MSG_WAITALL) == token
    return True


def exercise(fixture):
    fixture.panel()
    ingress = fixture.setup_node("ingress")
    egress = fixture.setup_node("egress")
    fixture.children.stop(egress["process"])
    # A real local TOML override before the Agent starts, not an in-process
    # builder or mocked admission.
    config = egress["config"]
    config.write_text("tunnel_max_connections = 512\n" + config.read_text())
    fixture.start_node(egress)
    fixture.ingress = fixture.group("entry", "ingress", [ingress])
    fixture.group("exits", "egress", [egress])
    clients, accepted = [], []
    stop = threading.Event()
    with socket.socket() as server:
        server.bind((TARGET, 0))
        server.listen(512)
        server.setblocking(False)
        thread = threading.Thread(target=echo_connections, args=(server, stop, accepted), daemon=True)
        thread.start()
        try:
            route = fixture.make_route([(egress, "tls")], ingress, target_port=server.getsockname()[1])
            fixture.statuses(route, [ingress, egress])
            wait_until("ingress and egress listeners", lambda:
                       fixture.user_port in owned_listeners(ingress["process"]) and
                       egress["ports"]["tls"] in owned_listeners(egress["process"]))
            assert probe(fixture.user_port, b"check")
            print("PASS: independently enrolled Agents forward over TLS with the TOML override", flush=True)
            with selectors.DefaultSelector() as selector:
                for index in range(280):
                    client = socket.create_connection((LO, fixture.user_port), timeout=4)
                    clients.append(client)
                    client.sendall(index.to_bytes(2, "big"))
                    client.setblocking(False)
                    selector.register(client, selectors.EVENT_READ, (index, bytearray()))
                deadline = time.monotonic() + 30
                replies = set()
                while selector.get_map() and time.monotonic() < deadline:
                    for key, _ in selector.select(0.1):
                        index, reply = key.data
                        data = key.fileobj.recv(2 - len(reply))
                        assert data, f"flow {index} closed before echo"
                        reply.extend(data)
                        if len(reply) == 2:
                            assert reply == index.to_bytes(2, "big"), f"incorrect response for flow {index}"
                            replies.add(index)
                            selector.unregister(key.fileobj)
                assert len(replies) == 280, f"only {len(replies)}/280 concurrent flows replied"
                # No client closed before all replies arrived. Confirm a
                # different second challenge on every still-retained connection.
                for index, client in enumerate(clients):
                    client.settimeout(4)
                    token = (index + 280).to_bytes(2, "big")
                    client.sendall(token)
                    assert client.recv(2, socket.MSG_WAITALL) == token
                print("PASS: 280/280 simultaneous retained TLS flows replied twice", flush=True)
        finally:
            for client in clients:
                client.close()
            stop.set()
            thread.join(3)
            for peer in accepted:
                peer.close()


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
            raise SystemExit(f"binary missing or not executable: {path}")
    if opts.parent_netns_fd is None:
        with contextlib.ExitStack() as stack:
            fd = os.open("/proc/self/ns/net", os.O_RDONLY)
            stack.callback(os.close, fd)
            sys.exit(subprocess.call(["unshare", "--user", "--map-root-user", "--net", "--",
                                     sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:],
                                     "--parent-netns-fd", str(fd)], pass_fds=(fd,)))
    configure_loopback(opts.parent_netns_fd)
    opts.panel, opts.agent = opts.panel.resolve(), opts.agent.resolve()
    os.umask(0o077)
    fixture_type = runpy.run_path(str(Path(__file__).with_name("test-signed-tunnel.py")))["Fixture"]
    with tempfile.TemporaryDirectory(prefix="relvo-tunnel-capacity-") as directory:
        fixture = fixture_type(opts, Path(directory))
        try:
            exercise(fixture)
        finally:
            fixture.close()


if __name__ == "__main__":
    main()
