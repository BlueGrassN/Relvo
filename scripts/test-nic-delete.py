#!/usr/bin/env python3
"""Delete a signed three-agent route before the egress reports a mixed batch."""
import argparse
import contextlib
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import UUID

from nic_fixture.network import ADDR, Network
from signed_tunnel_fixture.local import configure_loopback, process_alive, wait_until
from signed_tunnel_fixture.outage import totals


def acknowledged(state, sequence):
    """Read this fresh fixture's Sent and full Ack frames (agent src/wal/format.rs)."""
    with (state / "traffic.wal").open("rb") as file:
        data = file.read(1024 * 1024 + 1)
    assert len(data) <= 1024 * 1024, "unexpected fixture WAL growth"
    offset = 0
    sent = False
    while offset + 4 <= len(data):
        size = int.from_bytes(data[offset:offset + 4], "big")
        start, end = offset + 4, offset + 4 + size
        if end + 16 > len(data):
            return False  # The writer may be finishing the last frame.
        body = data[start:end]
        assert body and hashlib.sha256(body).digest()[:16] == data[end:end + 16]
        if body[0] in (3, 4):
            assert len(body) == 9
            if int.from_bytes(body[1:], "big") == sequence:
                if body[0] == 4:
                    assert sent, "missing Sent frame before Ack"
                    return True
                sent = True
        offset = end + 16
    return False


class DeleteCase(Network):
    def setup(self):
        self.panel()
        self.layout()
        for role in ("ingress", *ADDR):
            node = self.setup_node(role)
            group = self.group(role + "-group", role, [node])
            if role == "ingress":
                self.ingress = group
            wait_until(f"{role} established control", lambda: process_alive(node["process"], role)
                       and (node["state"] / "crl-wire.json").is_file())
        entry = self.nodes["ingress"]
        self.live_port, extra = self.user_port, self.alloc()
        self.api.call("PATCH", "/nodes/" + entry["id"],
                      {"port_pool_spec": f"{self.live_port},{extra}"})
        path = [(self.nodes[name], "tls") for name in ADDR]
        self.live = self.make_route(path, entry)
        self.user_port = extra
        self.removed = self.make_route(path, entry)
        for key in (self.removed, self.live):
            self.statuses(key, list(self.nodes.values()))
        self.up, self.down = len(self.echo.challenge), len(self.echo.response)
        self.wire = self.up + self.down

    def read(self, sql, args=()):
        url = (self.root / "panel.db").as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(url, uri=True)) as db:
            return db.execute(sql, args).fetchall()

    def mixed(self):
        # Pair each active and retired item with a common persisted receipt.
        # Separate seq IDs would not exercise the original batch rejection.
        return self.read("""
            SELECT n.name, a.leg_role, d.leg_role, length(b.period_receipt_v1), d.seq_id
            FROM late_traffic_delta d
            JOIN traffic_delta a ON (a.node_id,a.seq_id)=(d.node_id,d.seq_id)
            JOIN traffic_batch b ON (b.node_id,b.seq_id)=(d.node_id,d.seq_id)
            JOIN node n ON n.id=d.node_id
            WHERE d.route_id IN (?,?) AND a.route_id IN (?,?)
            ORDER BY n.name
        """, (self.removed, UUID(self.removed).bytes, self.live, UUID(self.live).bytes))

    def check(self, live_exchanges):
        rows = self.read("""
            SELECT n.name, d.leg_role, count(*), sum(d.raw_in_bytes), sum(d.raw_out_bytes),
                   sum(d.wire_rx_bytes), sum(d.wire_tx_bytes), sum(d.billed_bytes)
            FROM late_traffic_delta d JOIN node n ON n.id=d.node_id
            WHERE d.route_id IN (?,?)
            GROUP BY n.name,d.leg_role ORDER BY n.name
        """, (self.removed, UUID(self.removed).bytes))
        assert not totals(self.root, self.removed)
        assert not self.read("SELECT 1 FROM route WHERE id IN (?,?)",
                             (self.removed, UUID(self.removed).bytes))
        expected = [(name, name, name, 32) for name in sorted(self.nodes)]
        mixed = self.mixed()
        assert [row[:-1] for row in mixed] == expected
        wait_until("Agent WAL confirms every mixed receipt",
                   lambda: all(acknowledged(self.nodes[name]["state"], seq)
                               for name, *_, seq in mixed))
        assert len(rows) == 3 and [r[0] for r in rows] == sorted(self.nodes)
        for name, role, count, up, down, rx, tx, billed in rows:
            assert name == role and count == 2 and rx == tx == 2 * self.wire
            raw = (2 * self.up, 2 * self.down) if name == "ingress" else (0, 0)
            assert (up, down) == raw and billed == sum(raw)
        active = totals(self.root, self.live)
        assert len(active) == 3 and [r[0] for r in active] == sorted(self.nodes)
        node_totals = {}
        for name, role, _, up, down, rx, tx in active:
            assert name == role and rx == tx == live_exchanges * self.wire
            raw = (live_exchanges * self.up, live_exchanges * self.down) if name == "ingress" else (0, 0)
            assert (up, down) == raw
            key = self.nodes[name]["id"]
            items = self.api.call("GET", f"/traffic/nodes/{key}/rollups?bucket_type=day")["items"]
            values = [sum(row[k] for row in items)
                      for k in ("nic_rx_bytes", "nic_tx_bytes", "counted_quota_bytes")]
            wire = (live_exchanges + 2) * self.wire
            assert values == [wire, wire, 2 * wire]
            node_totals[name] = dict(rx=values[0], tx=values[1], quota=values[2])
        items = self.api.call("GET", f"/traffic/routes/{self.live}/rollups?bucket_type=hour")["items"]
        assert sum(row["billed_bytes"] for row in items) == live_exchanges * self.wire
        return node_totals

    def run(self):
        self.setup()
        # First obtain one committed receipt per node on the route to retire.
        assert self.echo.probe(self.user_port)
        wait_until("initial reports", lambda: len(totals(self.root, self.removed)) == 3)
        assert self.echo.probe(self.live_port)
        assert self.echo.probe(self.user_port)
        start = time.monotonic()
        # Keep the egress's real sample pending until after the HTTP commit.
        egress = self.nodes["egress"]["process"]
        egress.send_signal(signal.SIGSTOP)
        try:
            self.api.call("DELETE", "/routes/" + self.removed, status=204)
            elapsed = time.monotonic() - start
            self.closed(self.nodes["ingress"])
            wait_until("ingress and relay mixed receipts", lambda: len(self.mixed()) == 2)
            assert [r[0] for r in self.mixed()] == ["ingress", "relay"]
            assert self.read("""
                SELECT count(*), sum(wire_tx_bytes) FROM late_traffic_delta d
                JOIN node n ON n.id=d.node_id WHERE n.name='egress'
            """) == [(1, self.wire)]
        finally:
            egress.send_signal(signal.SIGCONT)
        wait_until("delayed egress mixed receipt", lambda: len(self.mixed()) == 3)
        initial = self.check(1)
        self.children.stop(self.panel_process)
        self.restart_panel()
        assert self.check(1) == initial
        self.statuses(self.live, list(self.nodes.values()))
        assert self.echo.probe(self.live_port)
        assert self.echo.calls == 4
        wait_until("surviving rule still bills after restart",
                   lambda: sum(r[-1] for r in totals(self.root, self.live)) == 6 * self.wire,
                   seconds=60)
        after = self.check(2)
        return {"network": "Linux private veth", "agents": 3, "tls_hops": 2,
                "request_bytes": self.up, "response_bytes": self.down,
                "delete_ack_ms": round(1000 * elapsed, 2), "mixed_batch_nodes": len(self.mixed()),
                "egress_held_until_after_delete": True, "exchanges_before_delete": 3,
                "mixed_receipts_confirmed_in_agent_wals": 3,
                "quota_after_late_batch_and_restart": initial,
                "quota_after_fourth_exchange": after}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--panel", "--agent", "--output"):
        parser.add_argument(arg, type=Path, required=True)
    parser.add_argument("--launcher-fd", type=int, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if not __debug__ or not hasattr(os, "setns"):
        sys.exit("requires Python 3.12+ with assertions enabled")
    if opts.launcher_fd is None:
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            sys.exit(subprocess.call(["unshare", "--user", "--map-root-user", "--net", "--",
                                      sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:],
                                      "--launcher-fd", str(parent)], pass_fds=(parent,)))
        finally:
            os.close(parent)
    configure_loopback(opts.launcher_fd)
    opts.agent, opts.panel = opts.agent.resolve(strict=True), opts.panel.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-nic-delete-") as root:
        with contextlib.closing(DeleteCase(opts, Path(root))) as case:
            result = case.run()
    with opts.output.open("x", encoding="utf-8") as file:
        json.dump(result, file, ensure_ascii=False, indent=2)
        file.write("\n")
    print("PASS three mixed receipts, delayed egress, exact daily totals and restart")


if __name__ == "__main__":
    main()
