"""Listen to the authenticated operator's quota notifications on the temporary panel."""
import http.client
import json
import time

from signed_tunnel_fixture.local import LO


class Events:
    def __init__(self, api):
        self.samples = {}
        self.conn = http.client.HTTPSConnection(LO, api.port, context=api.context, timeout=18)
        self.conn.request("GET", "/api/v1/stream/events", headers={
            "Origin": api.origin, "Cookie": "; ".join(f"{k}={v}" for k,v in api.cookies.items())})
        self.stream = self.conn.getresponse()
        assert self.stream.status == 200

    def received(self, pending):
        pending = dict(pending)
        deadline = time.monotonic() + 20
        kind = ""
        while pending and time.monotonic() < deadline:
            line = self.stream.readline(65536)
            assert line and len(line) < 65536
            if line.startswith(b"event:"):
                kind = line[6:].strip().decode()
            if not line.startswith(b"data:"):
                continue
            if kind == "node.metrics":
                metrics = json.loads(line[5:])
                self.samples[metrics["node_id"]] = [metrics["nic_rx_bytes_total"], metrics["nic_tx_bytes_total"]]
            if not kind.startswith("node_quota_"):
                continue
            item = json.loads(line[5:])
            node = item["node_id"]
            if node not in pending:
                continue
            action, limit = pending[node]
            expected = {"alert": "alert", "no_new": "no_new"}.get(action, "fused")
            if kind == "node_quota_" + expected and item["action"] == action and item["monthly_traffic_limit_bytes"] == limit:
                assert int(item["counted_quota_bytes"]) == limit
                pending.pop(node)
        assert not pending, "missing quota notification at the exact configured limit"

    def close(self):
        self.stream.close()
        self.conn.close()
