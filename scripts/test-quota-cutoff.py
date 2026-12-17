#!/usr/bin/env python3
"""Exercise TCP quota cutoff using a real panel and two enrolled agents.

Run python3 scripts/test-quota-cutoff.py --panel TARGET/relvo-panel --agent TARGET/relvo-agent
on Linux with openssl and unshare. Each case has its own loopback network, identities
and SQLite database. Only actual transfers trigger quota exhaustion.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
from typing import NamedTuple

sys.dont_write_bytecode = True

from restore_fixture.lifecycle import request
from signed_tunnel_fixture.local import (LO, TARGET, configure_loopback, owned_listeners,
                                          process_alive, wait_until)
from signed_tunnel_fixture.outage import UP, DOWN, exchange, stream, totals


HARD, GRACEFUL = "hard_cut", "graceful_drain"
LIMIT, HEADROOM = 131_072, 1_000_000
UNIT = UP + DOWN


class Case(NamedTuple):
    trigger: str
    override: str | None
    policy: str | None
    expected: str


# Opposite policy values make it observable whether an override actually wins.
CASES = {
    "override-hard": Case("rule", HARD, GRACEFUL, HARD),
    "override-graceful": Case("rule", GRACEFUL, HARD, GRACEFUL),
    "default": Case("rule", None, None, HARD),
    "rule-hard": Case("rule", None, HARD, HARD),
    "rule-graceful": Case("rule", None, GRACEFUL, GRACEFUL),
    "workspace-hard": Case("workspace", None, HARD, HARD),
    "workspace-graceful": Case("workspace", None, GRACEFUL, GRACEFUL),
}


def provision(panel, case, target_port):
    panel.panel()
    entry = panel.setup_node("entry")
    exit_node = panel.setup_node("exit")
    panel.ingress = panel.group("entries", "ingress", [entry])
    panel.egress = panel.group("exits", "egress", [exit_node])
    for node in (entry, exit_node):
        wait_until("enrolled control identity and signed CRL", lambda n=node:
                   process_alive(n["process"], n["name"]) and (n["state"] / "crl-wire.json").is_file())

    grant = None
    if case.policy:
        cap = LIMIT if case.trigger == "workspace" else HEADROOM
        policy = panel.api.call("POST", "/quota-policies", dict(
            name="capped", traffic_limit_bytes=cap,
            max_rules=1, max_ports=1, allow_direct=False, allow_udp=False,
            allowed_ingress_group_ids=[panel.ingress], allowed_egress_group_ids=[panel.egress],
            cutoff_mode=case.policy), 201)
        assert policy["cutoff_mode"] == case.policy
        created = panel.api.call("POST", "/quota-grants", dict(
            workspace_id=panel.workspace, policy_id=policy["id"], total_bytes=cap), 201)
        assert created["total_bytes"] == cap and created["used_bytes"] == 0
        grant = created["id"]

    limit = LIMIT if case.trigger == "rule" else HEADROOM
    body = request(panel, exit_node, matcher_value=str(panel.user_port),
                   pinned_ingress_node_id=entry["id"], traffic_limit_bytes=limit)
    body["targets"][0]["port"] = target_port
    if case.override:
        body["cutoff_mode_override"] = case.override
    row = panel.api.call("POST", "/routes", body, 201)
    assert row.get("cutoff_mode_override") == case.override
    assert row["traffic_limit_bytes"] == limit
    route = row["id"]
    panel.statuses(route, [entry, exit_node])
    assert panel.user_port in owned_listeners(entry["process"])
    return route, grant


def check_billing(panel, route, grant, exchanges):
    """Wait for both independently reporting agents. Only the ingress is billable."""
    delivered = exchanges * UNIT

    def settled():
        rows = totals(panel.root, route)
        if len(rows) != 2 or {r[0]: r[1] for r in rows} != {"entry": "ingress", "exit": "egress"}:
            return False
        for _, role, _, up, down, rx, tx in rows:
            expected = (exchanges * UP, exchanges * DOWN) if role == "ingress" else (0, 0)
            if (rx, tx) != (delivered, delivered) or (up, down) != expected:
                return False
        return True

    wait_until("exact TLS payload counters on both legs", settled, seconds=45)
    row = panel.api.call("GET", f"/routes/{route}")
    assert row["lifecycle_state"] == "quota_exceeded"
    assert row["traffic_used_bytes"] == delivered
    if grant:
        quota = panel.api.call("GET", f"/quota-grants/{grant}")
        assert quota["used_bytes"] == min(quota["total_bytes"], delivered)
        return quota["used_bytes"]
    return None


def persisted_view(node, active_route=None):
    """Fingerprint complete verified-message frames, including full replacements.

    The agent verifies the signed messages. Here we only check its WAL framing
    and digest so an unfinished append cannot count as a changed view.
    """
    try:
        with (node["state"] / "snapshot.wal").open("rb") as file:
            data = file.read(1024 * 1024 + 1)
    except FileNotFoundError:
        return None
    assert len(data) <= 1024 * 1024, "unexpected test snapshot size"
    offset = 0
    while offset < len(data):
        if offset + 4 > len(data):
            return None
        start = offset + 4
        end = start + int.from_bytes(data[offset:start], "big")
        if end + 16 > len(data):
            return None
        body = data[start:end]
        assert body and body[0] in (1, 2)
        assert hashlib.sha256(body).digest()[:16] == data[end:end + 16]
        offset = end + 16
    if not data or (active_route and active_route.encode() not in data):
        return None
    return hashlib.sha256(data).digest()


def refused(port):
    try:
        with socket.create_connection((LO, port), timeout=2):
            raise AssertionError("a new connection was admitted after quota exhaustion")
    except ConnectionRefusedError:
        pass


def check_stream(client, peer, mode):
    if mode == HARD:
        for sock in (client, peer):
            try:
                assert sock.recv(1) == b"", "unexpected data after hard cutoff"
            except ConnectionResetError:
                pass
            except TimeoutError as error:
                raise AssertionError("hard cutoff left an established stream open") from error
        return 0

    assert mode == GRACEFUL
    exchange(client, peer)
    client.shutdown(socket.SHUT_WR)
    assert peer.recv(1) == b"", "target did not see client EOF"
    peer.shutdown(socket.SHUT_WR)
    assert client.recv(1) == b"", "client did not see target EOF"
    return 1


def exercise(panel, name):
    case = CASES[name]
    assert UNIT + UP < LIMIT < 2 * UNIT and 3 * UNIT < HEADROOM
    with socket.socket() as listener:
        # The target lives on the private loopback alias used by the TLS fixture.
        listener.bind((TARGET, 0))
        listener.listen()
        listener.settimeout(5)
        route, grant = provision(panel, case, listener.getsockname()[1])
        before = {key: wait_until("active signed view", lambda n=node: persisted_view(n, route))
                  for key, node in panel.nodes.items()}

        def withdrawn():
            row = panel.api.call("GET", f"/routes/{route}")
            if row["lifecycle_state"] != "quota_exceeded" or row["traffic_used_bytes"] != 2 * UNIT:
                return False
            return panel.user_port not in owned_listeners(panel.nodes["entry"]["process"])

        with stream(panel.user_port, listener) as (client, peer):
            # The first exchange is below both limits. Cross the smaller one
            # on a second response on exactly the same established sockets.
            assert panel.api.call("GET", f"/routes/{route}")["lifecycle_state"] == "active"
            assert panel.user_port in owned_listeners(panel.nodes["entry"]["process"])
            exchange(client, peer)
            wait_until("quota crossing and removal of the ingress listener", withdrawn, seconds=90)
            refused(panel.user_port)
            check_billing(panel, route, grant, 2)
            # A suspended tunnel may be entirely absent from a new view.
            # Its old route status alone cannot establish receipt by either agent.
            for key, node in panel.nodes.items():
                wait_until("changed signed view", lambda n=node, old=before[key]:
                           persisted_view(n) not in (None, old))
            extra = check_stream(client, peer, case.expected)

    used = check_billing(panel, route, grant, 2 + extra)
    refused(panel.user_port)
    for node in panel.nodes.values():
        process_alive(node["process"], node["name"])
    result = dict(case=name, trigger=case.trigger, route_override=case.override, policy=case.policy,
                  cutoff=case.expected, limit_bytes=LIMIT, initial_bytes=2 * UNIT,
                  extra_bytes=extra * UNIT, route_bytes=(2 + extra) * UNIT,
                  grant_bytes=used, new_connections_refused=2, changed_views=len(before))
    print("PASS", json.dumps(result, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--panel", "--agent"):
        parser.add_argument(arg, type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument("--case", choices=CASES)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if not __debug__:
        parser.error("requires Python assertions")
    if opts.parent_netns_fd is None:
        names = [opts.case] if opts.case else list(CASES)
        failed = []
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            for name in names:
                print("Testing", name, flush=True)
                status = subprocess.call([
                    "unshare", "--user", "--map-root-user", "--net", "--pid", "--fork",
                    "--mount-proc", "--kill-child=KILL", "--", sys.executable, "-B",
                    str(Path(__file__).resolve()), "--panel", opts.panel, "--agent", opts.agent,
                    "--case", name, "--parent-netns-fd", str(parent),
                ], pass_fds=(parent,))
                if status:
                    failed.append(name)
        finally:
            os.close(parent)
        if failed:
            sys.exit("FAILED quota cutoff cases: " + ", ".join(failed))
        print(f"PASS {len(names)} quota cutoff cases")
        return

    configure_loopback(opts.parent_netns_fd)
    os.umask(0o077)
    for key in list(os.environ):
        if key.lower().endswith("_proxy") or key.startswith(("RELVO_", "FAKETIME", "LD_PRELOAD")):
            del os.environ[key]
    fixture = runpy.run_path(str(Path(__file__).with_name("test-signed-tunnel.py")))["Fixture"]
    with tempfile.TemporaryDirectory(prefix="relvo-cutoff-") as directory:
        os.environ.update(HOME=directory, TMPDIR=directory, XDG_CONFIG_HOME=directory, NO_PROXY="*")
        with contextlib.closing(fixture(opts, Path(directory))) as panel:
            exercise(panel, opts.case)


if __name__ == "__main__":
    main()
