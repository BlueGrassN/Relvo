"""Signed direct routes sharing one real TCP listener in the isolated stack."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import secrets
import select
import socket
import ssl
import threading

from .local import Echo, LO, TARGET, owned_listeners, wait_until
from .outage import totals

LEFT, RIGHT, MOVED = "left.sni.test", "right.sni.test", "new.sni.test"


def hello(name):
    out = ssl.MemoryBIO()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


@contextmanager
def origin():
    with socket.socket() as server:
        server.bind((TARGET, 0))
        server.listen()
        server.settimeout(4)
        yield server


def denied(port, listeners, payload):
    with socket.create_connection((LO, port), 4) as client:
        try:
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            assert not client.recv(1), "unexpected response for an unmatched name"
        except ConnectionResetError:
            pass
    assert not select.select(listeners, [], [], .1)[0], "unmatched ClientHello reached an origin"


def exchange(port, name, listener, size, barrier=None):
    request = hello(name) + secrets.token_bytes(size)
    response = secrets.token_bytes(size + 103)
    with socket.create_connection((LO, port), 4) as client:
        client.sendall(request[:9])
        if barrier:
            barrier.wait(timeout=4)
        client.sendall(request[9:])
        with listener.accept()[0] as peer:
            peer.settimeout(4)
            assert Echo.read(peer, len(request)) == request, "corrupt, repeated or misrouted ClientHello"
            peer.sendall(response)
            assert Echo.read(client, len(response)) == response, "misrouted reply"
    return len(request), len(response)


@contextmanager
def live_tls(fixture, origin, name):
    """Keep both TLS endpoints alive across signed listener changes."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(fixture.root / "https.pem", fixture.root / "https.key")
    client = ssl.create_default_context(cafile=str(fixture.root / "ca.pem"))

    def accept():
        with origin.accept()[0] as sock:
            sock.settimeout(4)
            return server.wrap_socket(sock, server_side=True)

    with ThreadPoolExecutor(1) as pool:
        result = pool.submit(accept)
        with socket.create_connection((LO, fixture.user_port), 4) as sock:
            with client.wrap_socket(sock, server_hostname=name) as tls, result.result() as peer:
                def verify():
                    challenge = secrets.token_bytes(32)
                    tls.sendall(challenge)
                    assert Echo.read(peer, len(challenge)) == challenge
                    peer.sendall(challenge[::-1])
                    assert Echo.read(tls, len(challenge)) == challenge[::-1]

                verify()
                yield verify


def tls_exchange(fixture, origin, name):
    with live_tls(fixture, origin, name):
        pass


def exercise(fixture, ingress):
    api, port = fixture.api, fixture.user_port

    def request(name, listener):
        return dict(workspace_id=fixture.workspace, ingress_group_id=fixture.ingress, protocol="tcp",
                    matcher_type="tls_sni", matcher_value=name, listen_port_start=port, listen_port_end=port,
                    targets=[dict(host=TARGET, port=listener.getsockname()[1], allow_private_lan=True)])

    def create(name, listener):
        route = api.call("POST", "/routes", request(name, listener), 201)["id"]
        fixture.statuses(route, [ingress])
        return route

    def prior():
        return {ingress["id"]: api.call("GET", "/nodes/" + ingress["id"])["config_version"]}

    with origin() as a, origin() as b:
        first, second = create(LEFT.upper(), a), create(RIGHT, b)
        assert port in owned_listeners(ingress["process"], wildcard_v4=True)
        api.call("POST", "/routes", request(LEFT, b), 409)
        api.call("POST", "/routes", dict(request(str(port), b), matcher_type="port"), 409)
        api.call("PATCH", "/routes/" + second, dict(matcher_value=LEFT), 409)
        print("PASS: conflicting shared names, exclusive port and rename rejected on", port, flush=True)
        barrier = threading.Barrier(2)
        with ThreadPoolExecutor(2) as pool:
            left = pool.submit(exchange, port, LEFT, a, 4079, barrier)
            right = pool.submit(exchange, port, RIGHT.upper(), b, 27041, barrier)
            expected = {first: left.result(), second: right.result()}
        for bad in (hello("unknown.sni.test"), hello(None), hello(LEFT)[:-4], b"plain text"):
            denied(port, [a, b], bad)

        def accounted():
            for route, amounts in expected.items():
                rows = totals(fixture.root, route)
                if not rows:
                    return False
                assert len(rows) == 1 and rows[0][1] == "ingress", rows
                observed = rows[0][3:5]
                assert all(x <= y for x, y in zip(observed, amounts)), (observed, amounts)
                if observed != amounts:
                    return False
            return True

        wait_until("independent exact SNI traffic totals", accounted, seconds=65)
        print("PASS: shared SNI bidirectional replies, no unmatched dials, exact independent byte totals",
              list(expected.values()), flush=True)
        with ThreadPoolExecutor(2) as pool:
            left = pool.submit(tls_exchange, fixture, a, LEFT)
            right = pool.submit(tls_exchange, fixture, b, RIGHT)
            left.result()
            right.result()
        with live_tls(fixture, b, RIGHT) as still_open:
            version = prior()
            api.call("PATCH", "/routes/" + first, dict(matcher_value=MOVED))
            fixture.statuses(first, [ingress], version)
            still_open()
            denied(port, [a, b], hello(LEFT))
            exchange(port, MOVED, a, 127)
            exchange(port, RIGHT, b, 253)
            version = prior()
            api.call("PATCH", "/routes/" + first, dict(guard=dict(src_deny_cidrs=[LO + "/32"])))
            fixture.statuses(first, [ingress], version)
            still_open()
            denied(port, [a, b], hello(MOVED))
            exchange(port, RIGHT, b, 547)
            version = prior()
            api.call("DELETE", "/routes/" + first, status=204)
            fixture.statuses(second, [ingress], version)
            still_open()
            denied(port, [a, b], hello(MOVED))
            tls_exchange(fixture, b, RIGHT)
        print("PASS: active sibling TLS connection survived name edit, guard edit and removal on", port, flush=True)
        fixture.delete(second, ingress)
        print("PASS: parallel TLS handshakes, name replacement, isolated guards, surviving sibling, final close", flush=True)
