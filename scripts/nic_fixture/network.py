"""Two isolated network stacks and three kernel links within the private launcher."""
import os
import runpy
import subprocess
from pathlib import Path

from signed_tunnel_fixture.local import LO, TARGET, process_alive, wait_until
from signed_tunnel_fixture.peer import Bridge

Fixture = runpy.run_path(str(Path(__file__).resolve().parents[1] / "test-signed-tunnel.py"))["Fixture"]
ADDR = {"relay": "198.18.1.2", "egress": "198.18.2.2"}


class Network(Fixture):
    """The signed data path crosses veth. Only WSS control uses loopback bridges."""
    def __init__(self, options, temp):
        super().__init__(options, temp)
        self.stacks, self.bridges = {}, []

    def ns(self, name):
        if name is None:
            return []
        proc = self.stacks[name]
        process_alive(proc, name)
        return ["nsenter", f"--net=/proc/{proc.pid}/ns/net", "--"]

    def ip(self, name, *args):
        subprocess.run(self.ns(name) + ["ip", *args], check=True, timeout=4)

    def link(self, index, left, right):
        ports = [f"rv{index}a", f"rv{index}b"]
        self.ip(None, "link", "add", ports[0], "type", "veth", "peer", "name", ports[1])
        for end, name in enumerate((left, right)):
            dev = ports[end]
            if name:
                self.ip(None, "link", "set", dev, "netns", str(self.stacks[name].pid))
            self.ip(name, "addr", "add", f"198.18.{index}.{end+1}/30", "dev", dev)
            self.ip(name, "link", "set", dev, "up")

    def layout(self):
        outer = os.stat("/proc/self/ns/net").st_ino
        for name in ADDR:
            keeper = self.stacks[name] = self.children.run(name + "-net", ["unshare", "--net", "--", "sleep", "600"])
            wait_until("new network stack", lambda: process_alive(keeper, name) and
                       os.stat(f"/proc/{keeper.pid}/ns/net").st_ino != outer)
            self.ip(name, "link", "set", "lo", "up")
            net = os.open(f"/proc/{keeper.pid}/ns/net", os.O_RDONLY)
            try:
                control = (LO, self.panel_port)
                self.bridges.append(Bridge(control, net, control, None))
            finally:
                os.close(net)
        self.link(1, None, "relay")
        self.link(2, "relay", "egress")
        self.link(3, "egress", None)
        self.ip("egress", "route", "add", TARGET + "/32", "via", "198.18.3.2")

    def start_node(self, node):
        name = node["name"]
        if name not in ADDR:
            return super().start_node(node)
        cfg = node["config"]
        cfg.write_text(cfg.read_text().replace(f'"{TARGET}:', f'"{ADDR[name]}:'))
        self.api.call("PATCH", "/nodes/" + node["id"],
                      {"tunnel_endpoint": {"addr": ADDR[name], "port": node["ports"]["tls"]}})
        node["process"] = self.children.run(name, self.ns(name) + [self.options.agent, "--config", cfg])
        return node["process"]

    @staticmethod
    def hops(paths):
        hops = Fixture.hops(paths)
        for hop, (node, kind) in zip(hops, paths, strict=True):
            hop["endpoint"] = f'{ADDR[node["name"]]}:{node["ports"][kind]}'
        return hops

    def counters(self):
        out = {}
        for name in ADDR:
            p = self.nodes[name]["process"]
            process_alive(p, name)
            lines = Path(f"/proc/{p.pid}/net/dev").read_text().splitlines()[2:]
            rows = [line.split(":", 1)[1].split() for line in lines if line.strip().startswith("rv")]
            assert len(rows) == 2
            out[name] = [sum(int(row[i]) for row in rows) for i in (0, 8)]
        return out

    def close(self):
        for bridge in self.bridges:
            bridge.close()
        super().close()
