#!/usr/bin/env python3
"""E2E-21: signed TCP across isolated Linux interfaces, with the shipped executables."""
import argparse
import contextlib
import json
import http.client
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from nic_fixture.network import ADDR, Network
from nic_fixture.events import Events
from signed_tunnel_fixture.local import LO, configure_loopback, owned_listeners, process_alive, wait_until
from signed_tunnel_fixture.outage import totals


class Case(Network):
    def patch(self, node, **values):
        return self.api.call("PATCH", f'/nodes/{node["id"]}', values)

    def quota(self, node, action, count):
        return self.patch(node, over_limit_action=action, monthly_traffic_limit_bytes=count * self.unit)

    def probe(self, port=None):
        before = self.echo.calls
        def once():
            # A signed view replacement can invalidate an in-flight handshake.
            # Never retry if the target already accepted any challenge.
            assert self.echo.calls == before, "lost target reply"
            return self.echo.probe(port or self.user_port)
        wait_until("independent target reply", once, 5)
        assert self.echo.calls == before + 1

    def denied(self, port):
        previous = self.echo.calls
        for _ in range(2):
            try:
                assert not self.echo.probe(port), "blocked path delivered a reply"
            except ConnectionError:
                pass
        assert self.echo.calls == previous
        for n in self.nodes.values():
            process_alive(n["process"], n["name"])

    def rollups(self, count, *, measured=None):
        wire = self.payload * count
        assert self.echo.calls == count
        rows = {}
        # A withheld egress can cause a real, chargeable partial write on
        # an earlier leg. Compare the leg under test to successful deliveries.
        for name in ([measured] if measured else ADDR):
            key = self.nodes[name]["id"]
            def check():
                items = self.api.call("GET", f"/traffic/nodes/{key}/rollups?bucket_type=day")["items"]
                values = [sum(item[k] for item in items)
                          for k in ("nic_rx_bytes", "nic_tx_bytes", "counted_quota_bytes")]
                rows[name] = values
                return values == [wire, wire, self.unit * count]
            try:
                wait_until(f"{name} exact node RX, TX and counted quota", check)
            except AssertionError as exc:
                raise AssertionError(f"{name}: expected {wire} RX/TX, observed {rows[name]}") from exc
        return rows

    def check_first_leg_totals(self):
        rows = totals(self.root, self.primary)
        assert len(rows) == 3
        for name, role, _, up, down, rx, tx in rows:
            assert name == role and name in self.nodes
            assert rx == tx == 2 * self.payload
            expected = (2 * len(self.echo.challenge), 2 * len(self.echo.response)) if role == "ingress" else (0, 0)
            assert (up, down) == expected
        items = self.api.call("GET", f"/traffic/routes/{self.primary}/rollups?bucket_type=hour")["items"]
        assert sum(item["raw_in_bytes"] + item["raw_out_bytes"] for item in items) == 2 * self.payload

    def new_route(self, role, events):
        """no_new gates previously undelivered routes, preserving the existing one."""
        node = self.nodes[role]
        n = self.echo.calls
        # Nodes flush on different ticks. Wait for this node's own counters
        # before using the existing total as an exact administrative limit.
        self.rollups(n, measured=role)
        assert self.quota(node, "no_new", n)["status"] == "online"
        events.received({node["id"]: ("no_new", n * self.unit)})
        entry = self.nodes["ingress"]
        self.probe()
        original = self.user_port
        extra = self.user_port = self.alloc()
        self.patch(entry, port_pool_spec=f"{original},{extra}")
        route = self.make_route(self.path, entry)
        self.statuses(route, [other for name, other in self.nodes.items() if name != role])
        assert extra in owned_listeners(entry["process"])
        self.denied(extra)
        self.quota(node, "no_new", 100)
        start = time.monotonic()
        self.statuses(route, [node])
        assert time.monotonic() - start < 5, "quota update waited for a later sweep"
        self.probe(extra)
        self.rollups(n + 2, measured=role)
        # The three clocks are independent. Deleting the temporary route
        # before its final WAL reports land could discard a late observation.
        def reported():
            rows = totals(self.root, route)
            return len(rows) == 3 and all(min(row[-2:]) >= self.payload for row in rows)
        wait_until("all three nodes reported the restored route", reported)
        self.delete(route, entry)
        self.user_port = original
        self.quota(node, "alert", 100)
        print(f"PASS {role} no_new, retained route and restored new route", flush=True)

    def resume_denied(self, node):
        api = self.api
        with contextlib.closing(http.client.HTTPSConnection(LO, api.port, context=api.context, timeout=4)) as conn:
            headers = {"Origin": api.origin, "Content-Type": "application/json",
                       "Cookie": "; ".join(f"{k}={v}" for k,v in api.cookies.items()),
                       "x-csrf-token": api.cookies["relvo_csrf"]}
            conn.request("POST", f'/api/v1/nodes/{node["id"]}/resume', b"{}", headers)
            with conn.getresponse() as response:
                assert response.status == 409, "resume while over limit should conflict"

    def suspend(self, role, action, events):
        node, entry = self.nodes[role], self.nodes["ingress"]
        n = self.echo.calls
        assert self.quota(node, action, n + 1)["status"] == "online"
        self.probe()
        self.rollups(n + 1, measured=role)
        events.received({node["id"]: (action, (n + 1) * self.unit)})
        status = "paused_quota" if action == "pause" else "drain"
        assert self.api.call("GET", "/nodes/" + node["id"])["status"] == status
        self.closed(entry)
        self.denied(self.user_port)
        self.resume_denied(node)
        self.denied(self.user_port)
        raised = self.quota(node, action, 100)
        if action == "drain":
            assert raised["status"] == "drain"
            self.denied(self.user_port)
            self.api.call("POST", "/nodes/" + node["id"] + "/resume", {})
        else:
            assert raised["status"] == "online"
        wait_until("restored ingress listener", lambda: self.user_port in owned_listeners(entry["process"]), 5)
        self.statuses(self.primary, list(self.nodes.values()))
        self.probe()
        self.rollups(n + 2, measured=role)
        print(f"PASS {role} {action} threshold={(n+1)*self.unit}, blocked and restored", flush=True)
        return (n + 1) * self.unit

    def run_mode(self, mode):
        self.panel()
        self.layout()
        self.payload = len(self.echo.challenge) + len(self.echo.response)
        self.unit = self.payload * (2 if mode == "nic_bidir_rx_plus_tx" else 1)
        for role in ("ingress", *ADDR):
            node = self.setup_node(role)
            group = self.group(role + "-group", role, [node])
            if role == "ingress":
                self.ingress = group
            else:
                self.patch(node, node_billing_direction=mode, over_limit_action="alert",
                           billing_timezone="Asia/Shanghai" if role == "relay" else "UTC",
                           monthly_traffic_limit_bytes=2 * self.unit)
            wait_until(f"{role} established control", lambda: process_alive(node["process"], role)
                       and (node["state"] / "crl-wire.json").is_file())
        self.path = [(self.nodes[name], "tls") for name in ADDR]
        self.primary = self.make_route(self.path, self.nodes["ingress"])
        self.statuses(self.primary, list(self.nodes.values()))
        report = {"mode": mode, "tcp_payload_per_exchange": self.payload}
        with contextlib.closing(Events(self.api)) as events:
            before = self.counters()
            self.probe()
            report["below"] = self.rollups(1)
            self.probe()
            report["at_alert"] = self.rollups(2)
            events.received({self.nodes[name]["id"]: ("alert", 2 * self.unit) for name in ADDR})
            after = self.counters()
            report["veth_rx_tx_for_two"] = {
                name: [b - a for a, b in zip(before[name], after[name], strict=True)] for name in ADDR}
            for name in ADDR:
                assert min(report["veth_rx_tx_for_two"][name]) >= 2 * self.payload
                assert self.quota(self.nodes[name], "alert", 100)["status"] == "online"
            wait_until("single ingress attribution", lambda: len(totals(self.root, self.primary)) == 3)
            self.check_first_leg_totals()
            print(f"PASS {mode} below and exactly at alert, checked distinct veth pairs and ingress totals", flush=True)
            for role in ADDR:
                self.new_route(role, events)
                report[role] = {"no_new": "withheld/retained/restored"}
                for action in ("drain", "pause"):
                    report[role][action + "_blocked_then_restored_at"] = self.suspend(role, action, events)
            # The collector runs independently every 30s. Each latest sample
            # must fit between two reads from the same private kernel stack.
            final = self.counters()
            report["agent_totals"] = {}
            for name in ADDR:
                latest = events.samples[self.nodes[name]["id"]]
                assert all(low <= seen <= high for low, seen, high in
                           zip(after[name], latest, final[name], strict=True)), "foreign interface counters"
                report["agent_totals"][name] = latest
        report["exchanges"] = self.echo.calls
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    modes = ("nic_bidir_rx_plus_tx", "nic_tx_only")
    parser.add_argument("--mode", choices=modes, help="run a single billing direction")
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
    reports = []
    for mode in ([opts.mode] if opts.mode else modes):
        with tempfile.TemporaryDirectory(prefix="relvo-nic-") as root:
            with contextlib.closing(Case(opts, Path(root))) as test:
                reports.append(test.run_mode(mode))
    evidence = {"network": "Linux veth in private network namespaces", "billing": "per-leg wire bytes",
                "physical_nic": False, "results": reports}
    with opts.output.open("x", encoding="utf-8") as file:
        json.dump(evidence, file, ensure_ascii=False, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
