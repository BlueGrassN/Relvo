"""Run the local source-log reader against a real signed TCP/UDP rule."""
import json
import socket
import subprocess

from .local import LO, TARGET, Echo, owned_listeners, process_alive, wait_until

CLIENT = "127.0.0.29"
DATA = b"opaque-audit-test-message"


def exercise(fixture):
    node = fixture.setup_node("ingress")
    fixture.ingress = fixture.group("ingress", "ingress", [node])
    port = fixture.user_port

    def read(enabled=True):
        result = subprocess.run([fixture.options.agent, "source-log", node["id"]],
                                capture_output=True, text=True, timeout=4,
                                env=fixture.children.environment())
        if not enabled:
            assert result.returncode == 1 and not result.stdout
            return None
        assert result.returncode == 0 and not result.stderr
        return json.loads(result.stdout)

    with socket.socket() as server, socket.socket(type=socket.SOCK_DGRAM) as udp:
        server.bind((TARGET, 0))
        server.listen()
        server.settimeout(4)
        udp.bind(server.getsockname())
        udp.settimeout(4)

        def create(protocol):
            route = fixture.make_route([], node, server.getsockname()[1], protocol)
            fixture.statuses(route, [node])
            return route

        def tcp():
            with socket.create_connection((LO, port), 4, source_address=(CLIENT, 0)) as client:
                client.sendall(DATA)
                with server.accept()[0] as peer:
                    peer.settimeout(4)
                    assert Echo.read(peer, len(DATA)) == DATA
                    peer.sendall(b"ok")
                    assert Echo.read(client, 2) == b"ok"

        selected = create("tcp_udp")
        tcp()
        read(enabled=False)
        fixture.children.stop(node["process"])
        with node["config"].open("a") as out:
            out.write(f'\n[source_audit]\nrule_ids = ["{selected}"]\nttl_secs = 2\ncapture_secs = 20\n')
        process = fixture.start_node(node)
        wait_until("opted-in listener", lambda: process_alive(process, "ingress")
                   and port in owned_listeners(process))
        assert read() == []
        tcp()
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.bind((CLIENT, 0))
            for _ in range(2):
                client.sendto(DATA, (LO, port))
                received, source = udp.recvfrom(1024)
                assert received == DATA
                udp.sendto(b"ok", source)
                assert client.recv(2) == b"ok"
        rows = read()
        assert len(rows) == 2 and {r["protocol"] for r in rows} == {"tcp", "udp"}
        for row in rows:
            assert set(row) == {"src_ip", "rule_id", "at_unix", "protocol"}
            assert row["rule_id"] == selected and row["src_ip"] == CLIENT
            assert isinstance(row["at_unix"], int)
        wait_until("monotonic expiry", lambda: read() == [], seconds=6)
        fixture.delete(selected, node)
        other = create("tcp")
        assert other != selected
        tcp()
        assert read() == []
        fixture.delete(other, node)
        fixture.children.stop(process)
        read(enabled=False)
        public_log = (fixture.root / "ingress.log").read_bytes()
        assert DATA not in public_log and CLIENT.encode() not in public_log
        print("PASS: opt-in, selected rule, one entry per TCP/UDP session, TTL, local-only fields and close",
              flush=True)
