#!/usr/bin/env python3
"""Validate signed TCP and UDP origins, session prefixes and the mixed tunnel boundary."""
import argparse
import contextlib
import http.client
import importlib.util
import json
import os
import secrets
import select
import socket
import struct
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


def reject(api, method, path, req):
    """The shared fixture's success API helper expects a data envelope."""
    conn = http.client.HTTPSConnection(suite.LO, api.port, context=api.context, timeout=4)
    headers = {"Origin": api.origin, "Content-Type": "application/json",
               "Cookie": "; ".join(f"{k}={v}" for k, v in api.cookies.items()),
               "x-csrf-token": api.cookies["relvo_csrf"]}
    try:
        conn.request(method, "/api/v1" + path, json.dumps(req).encode(), headers)
        response = conn.getresponse()
        error = json.loads(response.read())  # REST returns a flat ApiErrorBody.
        assert isinstance(error, dict), "expected a flat REST error object"
        params = error.get("details")
        assert isinstance(params, dict), "expected structured REST error parameters"
        observed = (response.status, error.get("code"), params.get("field"), params.get("reason_code"))
        expected = (400, "VALIDATION_FAILED", "protocol", "signed_tunnel_udp_unavailable")
        assert observed == expected, f"{method}: unexpected HTTP status/code/field/reason: {observed!r}"
        assert "multiplexed UDP" in error.get("message", "")
    finally:
        conn.close()


def round_trip(client, target, port):
    sent = secrets.token_bytes(1200)
    received = secrets.token_bytes(836)
    client.sendto(sent, (suite.LO, port))
    data, sender = target.recvfrom(2048)
    assert data == sent, "the actual target should receive the client's datagram"
    target.sendto(received, sender)
    reply, source = client.recvfrom(2048)
    assert reply == received and source == (suite.LO, port)
    return sender


def v2_prefix(source, destination, transport):
    return (b"\r\n\r\n\x00\r\nQUIT\n" + struct.pack("!BBH", 0x21, transport, 12)
            + socket.inet_aton(source[0]) + socket.inet_aton(destination[0])
            + struct.pack("!HH", source[1], destination[1]))


def mapped_prefix(source, destination, transport):
    return (b"\r\n\r\n\x00\r\nQUIT\n" + struct.pack("!BBH", 0x21, transport, 36)
            + socket.inet_pton(socket.AF_INET6, f"::ffff:{source[0]}")
            + socket.inet_pton(socket.AF_INET6, f"::ffff:{destination[0]}")
            + struct.pack("!HH", source[1], destination[1]))


def proxy_policy(label):
    # The physical peer, client allowlist and explicit client denial are
    # distinct controls. A mapped /128 must authorize exactly one proxy.
    trusted = f"{suite.LO}/32" if label == "direct" else f"::ffff:{suite.LO}/128"
    # A concurrent IPv6 allowlist must not expand the trusted IPv4 range.
    return dict(trusted_proxies=[trusted, "::/0"],
                guard=dict(src_allow_cidrs=["::ffff:192.0.2.0/120"],
                           src_deny_cidrs=["::ffff:192.0.2.13/128"]))


def assert_quiet(listener, label):
    assert not select.select([listener], [], [], 0.15)[0], f"{label} accepted an invalid source"


def udp_prefix(source, destination):
    return v2_prefix(source, destination, 0x12)


def exercise_tcp(port, listener, version):
    claimed = ("192.0.2.11", 31010)
    target = listener.getsockname()
    for physical, ip in ((suite.TARGET, claimed[0]), (suite.LO, "192.0.2.13"),
                         (suite.LO, "203.0.113.11")):
        with socket.create_connection((suite.LO, port), timeout=5,
                                      source_address=(physical, 0)) as denied:
            try:
                denied.sendall(mapped_prefix((ip, claimed[1]), (suite.LO, port), 0x21) + b"denied")
                assert denied.recv(1) == b"", "unexpected reply to disallowed TCP client"
            except ConnectionResetError:
                pass
    assert_quiet(listener, "TCP")
    with socket.create_connection((suite.LO, port), timeout=5) as client:
        payload = secrets.token_bytes(300)
        prefix = (f"PROXY TCP4 {claimed[0]} {suite.LO} {claimed[1]} {port}\r\n".encode()
                  if version == "v1" else mapped_prefix(claimed, (suite.LO, port), 0x21))
        client.sendall(prefix + payload)
        with listener.accept()[0] as peer:
            peer.settimeout(5)
            expected = (f"PROXY TCP4 {claimed[0]} {target[0]} {claimed[1]} {target[1]}\r\n".encode()
                        if version == "v1" else v2_prefix(claimed, target, 0x11))
            assert suite.Echo.read(peer, len(expected) + len(payload)) == expected + payload
            reply = secrets.token_bytes(800)
            peer.sendall(reply)
            assert suite.Echo.read(client, len(reply)) == reply


def exercise_proxy(port, target, label):
    listen = (suite.LO, port)
    association = set()
    with contextlib.ExitStack() as stack:
        clients = []
        for index in range(2):
            sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            sock.bind((suite.LO, 0))
            sock.settimeout(5)
            clients.append((sock, (f"192.0.2.{index + 10}", 31000 + index)))
        # An untrusted physical proxy cannot inject a header. An authorized
        # peer must send a valid v2 DGRAM header on each inbound datagram.
        untrusted = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        untrusted.bind((suite.TARGET, 0))
        untrusted.sendto(udp_prefix(clients[0][1], listen) + b"untrusted", listen)
        untrusted.sendto(mapped_prefix(clients[1][1], listen, 0x22) + b"untrusted", listen)
        clients[0][0].sendto(b"missing-prefix", listen)
        for ip in ("192.0.2.13", "203.0.113.11"):
            clients[0][0].sendto(mapped_prefix((ip, 31010), listen, 0x22) + b"denied", listen)
        assert_quiet(target, label)
        origins = {}
        for seq, size in enumerate((64, 512, 1200)):
            for client, claimed in clients:
                if seq == 1:
                    client.sendto(b"missing-prefix-after-open", listen)
                payload = secrets.token_bytes(size)
                # The same association survives switching between canonical
                # IPv4 and IPv4-mapped IPv6 on the trusted incoming wire.
                header = (udp_prefix(claimed, listen) if seq == 1
                          else mapped_prefix(claimed, listen, 0x22))
                client.sendto(header + payload, listen)
                packet, sender = target.recvfrom(2048)
                destination = listen if label == "direct" else target.getsockname()
                prefix = udp_prefix(claimed, destination) if seq == 0 else b""
                assert packet == prefix + payload, f"{label} wrong source or session prefix"
                assert origins.setdefault(claimed, sender) == sender, f"{label} socket changed"
                association.add(sender)
                reply = secrets.token_bytes(size + 5)
                target.sendto(reply, sender)
                assert client.recvfrom(2048) == (reply, listen), f"{label} wrong return address"
        assert len(association) == 2, f"{label} clients share an upstream socket"
        suite.emit(f"PASS: {label} UDP v2 trusted sources, two sessions, first datagram only")


class ManagedUdpScope(suite.Fixture):
    def patch_and_wait(self, route, node, changes):
        prior = {r["node_id"]: r["applied_version"] for r in self.api.call("GET", f"/routes/{route}/status")}
        self.api.call("PATCH", f"/routes/{route}", changes)
        self.statuses(route, [node], prior)

    def shared_tcp_udp_budget(self, route, node, port, client, udp, association):
        # Bind the independent TCP fixture to the very same target authority as
        # UDP. Only one managed rule, not two unrelated per-protocol counters.
        with socket.socket() as tcp:
            tcp.bind(udp.getsockname())
            tcp.listen()
            tcp.settimeout(5)
            self.patch_and_wait(route, node, {"protocol": "tcp_udp", "max_concurrent_conns_override": 1})
            assert round_trip(client, udp, port) == association, "reload evicted the old UDP association"
            with socket.create_connection((suite.LO, port), timeout=5) as other:
                try:
                    rejected = other.recv(1) == b""
                except ConnectionResetError:
                    rejected = True
                assert rejected, "UDP's occupied slot was not counted by the TCP listener"
            self.patch_and_wait(route, node, {"max_concurrent_conns_override": 2})
            assert round_trip(client, udp, port) == association, "a cap change recreated the UDP socket"
            with socket.create_connection((suite.LO, port), timeout=5) as other:
                request, response = secrets.token_bytes(32), secrets.token_bytes(64)
                other.sendall(request)
                with tcp.accept()[0] as target:
                    target.settimeout(5)
                    assert suite.Echo.read(target, len(request)) == request
                    target.sendall(response)
                    assert suite.Echo.read(other, len(response)) == response
            suite.emit("PASS: preexisting UDP occupies the shared TCP+UDP limit after live edits, and survives a cap raise")

    def run(self):
        self.panel()
        entry, exit_node = self.setup_node("entry"), self.setup_node("exit")
        self.ingress = self.group("entries", "ingress", [entry])
        self.group("exits", "egress", [exit_node])
        for node in (entry, exit_node):
            suite.wait_until("real agent received the signed CRL", lambda n=node:
                             suite.process_alive(n["process"], n["name"])
                             and (n["state"] / "crl-wire.json").is_file())
        allowed, disabled = self.user_port, self.alloc()
        proxy_ports = {label: self.alloc() for label in ("direct", "tls", "wss")}
        tcp_ports = {label: self.alloc() for label in proxy_ports}
        pool = ",".join(map(str, [allowed, disabled, *proxy_ports.values(), *tcp_ports.values()]))
        self.api.call("PATCH", f'/nodes/{entry["id"]}', {"port_pool_spec": pool})
        with contextlib.ExitStack() as stack:
            target = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            target.bind((suite.TARGET, 0))
            target.settimeout(5)
            client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            client.bind((suite.LO, 0))
            client.settimeout(5)
            req = dict(workspace_id=self.workspace, ingress_group_id=self.ingress,
                       pinned_ingress_node_id=entry["id"], protocol="udp", direction="forward",
                       matcher_type="port", matcher_value=str(allowed), listen_ip_override=suite.LO,
                       listen_port_start=allowed, listen_port_end=allowed,
                       targets=[dict(host=suite.TARGET, port=target.getsockname()[1], allow_private_lan=True)],
                       hops=[])
            allowed_id = self.api.call("POST", "/routes", req, 201)["id"]
            self.statuses(allowed_id, [entry])
            first = round_trip(client, target, allowed)
            suite.emit("PASS: native panel and enrolled agent forward genuine direct UDP in both directions")
            for scheme in ("tls", "wss"):
                hop = dict(node_id=exit_node["id"], hop_index=0, scheme=scheme,
                           endpoint=f'{suite.TARGET}:{exit_node["ports"][scheme]}',
                           server_name=exit_node["id"].replace("-", "") + ".node.relvo.internal")
                reject(self.api, "POST", "/routes", dict(req, protocol="tcp_udp", hops=[hop],
                       matcher_value=str(disabled), listen_port_start=disabled, listen_port_end=disabled))
                reject(self.api, "PATCH", f"/routes/{allowed_id}", {"hops": [hop], "protocol": "tcp_udp"})

            with socket.socket(type=socket.SOCK_DGRAM) as probe, socket.socket() as tcp:
                probe.bind((suite.LO, disabled))
                tcp.bind((suite.LO, disabled))
                tcp.listen()
            suite.emit("PASS: mixed tunnel writes refused, neither user listener exists")
            saved = self.api.call("GET", f"/routes/{allowed_id}")
            assert saved["protocol"] == "udp" and not saved["hops"]
            assert round_trip(client, target, allowed) == first, "rejected edit disturbed the direct association"
            suite.emit("PASS: the unchanged direct UDP association still forwards on its original target socket")
            self.shared_tcp_udp_budget(allowed_id, entry, allowed, client, target, first)
            for label, port in proxy_ports.items():
                hops = [] if label == "direct" else self.hops([(exit_node, label)])
                rule = dict(req, hops=hops, matcher_value=str(port), listen_port_start=port,
                            listen_port_end=port, inbound_proxy_protocol="auto",
                            outbound_proxy_protocol="v2", **proxy_policy(label))
                route = self.api.call("POST", "/routes", rule, 201)["id"]
                self.statuses(route, [entry, exit_node] if hops else [entry])
                exercise_proxy(port, target, label)
            with socket.socket() as origin:
                origin.bind((suite.TARGET, 0))
                origin.listen()
                origin.settimeout(5)
                for label, port in tcp_ports.items():
                    hops = [] if label == "direct" else self.hops([(exit_node, label)])
                    recipients = [entry, exit_node] if hops else [entry]
                    rule = dict(req, hops=hops, matcher_value=str(port), listen_port_start=port,
                                listen_port_end=port, protocol="tcp", inbound_proxy_protocol="auto",
                                outbound_proxy_protocol="v1", **proxy_policy(label),
                                targets=[dict(host=suite.TARGET, port=origin.getsockname()[1],
                                              allow_private_lan=True)])
                    route = self.api.call("POST", "/routes", rule, 201)["id"]
                    self.statuses(route, recipients)
                    exercise_tcp(port, origin, "v1")
                    previous = {r["node_id"]: r["applied_version"]
                                for r in self.api.call("GET", f"/routes/{route}/status")}
                    self.api.call("PATCH", f"/routes/{route}", {"outbound_proxy_protocol": "v2"})
                    self.statuses(route, recipients, previous)
                    exercise_tcp(port, origin, "v2")
                    suite.emit(f"PASS: {label} TCP v1 and v2 after signed update, exact origin and replies")
                    suite.emit(f"PASS: {label} TCP and UDP mapped client guard, physical proxy trust and exact CIDR")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if not __debug__:
        raise SystemExit("refusing to run with Python assertions disabled")
    for binary in (opts.panel, opts.agent):
        if not os.access(binary, os.X_OK):
            raise SystemExit("missing native executable: " + str(binary))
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
    with tempfile.TemporaryDirectory(prefix="relvo-udp-scope-") as directory:
        fixture = ManagedUdpScope(opts, Path(directory))
        try:
            fixture.run()
        finally:
            fixture.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
