#!/usr/bin/env python3
"""Native Linux signed tunnel acceptance, with the real panel and agent executables.

Build using cargo build --locked -p relvo-panel -p relvo-agent, then:
  python3 scripts/test-signed-tunnel.py --panel TARGET/debug/relvo-panel --agent TARGET/debug/relvo-agent

--concurrent-group also exercises two simultaneous ingress hosts
in independent groups sharing a port, then in one group with revocation of a
control-disconnected member (requires Python >= 3.12).
--shared-sni verifies exact-name dispatch, hot updates and independent billing on one TCP socket.
--shared-udp exercises signed UDP over a TLS/WSS/TLS chain and requires nft.
--offline-seconds 600 also requires nft and verifies forwarding with the panel stopped.
Requires python3,
openssl, and unshare(CLONE_NEWUSER|CLONE_NEWNET). Never operates in the host
network namespace, alters the system trust store, or contacts external servers.
This is a code-level acceptance fixture, not a test of release signing or deployment.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from signed_tunnel_fixture.peer import Peer, stream
from signed_tunnel_fixture.local import (ADMIN, LO, TARGET, Api, Echo, Processes, configure_loopback,
                                         free_port, owned_listeners, process_alive, tls_material, wait_until)


def args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--panel", type=Path, required=True)
    p.add_argument("--agent", type=Path, required=True)
    p.add_argument("--embedded-agents", type=Path, help="verify authenticated built-in Agent downloads match this exported directory before enrollment")
    p.add_argument("--concurrent-group", action="store_true", help="also verify two concurrent ingress hosts in distinct local network namespaces")
    p.add_argument("--source-audit", action="store_true", help="only exercise local source recording and expiry")
    p.add_argument("--shared-sni", action="store_true", help="also exercise two direct SNI names on one listener")
    p.add_argument("--shared-udp", action="store_true", help="also verify signed multi-client UDP and accounting")
    p.add_argument("--offline-seconds", type=int, metavar="10..900", default=0,
                   help="verify sustained three-hop traffic and replay after a stopped panel")
    p.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    options = p.parse_args()
    if options.source_audit and (options.shared_sni or options.shared_udp or options.concurrent_group or options.offline_seconds):
        p.error("--source-audit is a standalone scenario")
    if options.offline_seconds and not 10 <= options.offline_seconds <= 900:
        p.error("outage must be 10 to 900 seconds")
    return options


def emit(msg):
    print(msg, flush=True)


class Fixture:
    def __init__(self, options, temp, *, https_days=1):
        self.options, self.root = options, temp
        self.children = Processes(temp)
        self.echo = None
        self.nodes = {}
        self.allocated = set()
        self.user_port = self.alloc()
        self.panel_port = self.alloc()
        self.control_port = self.alloc()
        tls_material(temp, days=https_days)
        self.api = Api(temp, self.panel_port)

    def alloc(self):
        while (p := free_port()) in self.allocated:
            pass
        self.allocated.add(p)
        return p

    def panel(self):
        password = secrets.token_urlsafe(32)
        (self.root / "init").write_text(password)
        lines = dict(listen=f"{LO}:{self.panel_port}", database_path=str(self.root / "panel.db"),
                     secret_dir=str(self.root / "private"), admin_email=ADMIN,
                     panel_domain=f"{LO}:{self.panel_port}", secret_base_path="", public_base_url=self.api.origin,
                     tls_cert_path=str(self.root / "https.pem"), tls_key_path=str(self.root / "https.key"))
        cfg = self.root / "panel.toml"
        cfg.write_text("".join(f"{k} = {json.dumps(v)}\n" for k, v in lines.items()))
        proc = self.panel_process = self.children.run("panel", [self.options.panel, "serve", "--config", cfg,
                                           "--init-token-file", self.root / "init"])
        wait_until("panel accepts login", lambda: process_alive(proc, "panel") and
                   self.api.call("POST", "/auth/login", {"email": ADMIN, "password": password}))
        self.api.call("PUT", "/settings/agent", {"host": LO, "port": self.control_port})
        self.workspace = self.api.call("GET", "/auth/me")["tenant_id"]
        # Read only the public signing key. No DB writes, CA keys, route state, or test-built signatures.
        with contextlib.closing(sqlite3.connect(f"file:{self.root}/panel.db?mode=ro", uri=True)) as db:
            self.public_key, = db.execute("SELECT panel_pubkey_hex FROM ca_store WHERE id=1").fetchone()
        if not self.public_key or len(self.public_key) != 64:
            raise AssertionError("missing panel public key")
        self.echo = Echo(port=self.alloc())
        emit("PASS: native TLS panel, real login, operator-scoped signing key")

        def restart():
            self.api.cookies.clear()
            process = self.panel_process = self.children.run(
                "panel", [self.options.panel, "serve", "--config", cfg])
            wait_until("restarted panel accepts login", lambda: process_alive(process, "panel") and
                       self.api.call("POST", "/auth/login", {"email": ADMIN, "password": password}))

        self.restart_panel = restart

    @property
    def endpoint(self):
        return f"wss://{LO}:{self.control_port}/agent-ws"

    def setup_node(self, name, *, max_offline_secs=None):
        ports = {kind: self.alloc() for kind in ("tls", "wss")}
        # A real enclave endpoint on isolated lo, not a public or fixture-rewritten dial.
        data = self.api.call("POST", "/nodes", dict(name=name, port_pool_spec=str(self.user_port),
                             listen_ips=[LO], public_addrs=[], tunnel_endpoint={"addr": TARGET, "port": ports["tls"]},
                             ed25519_pubkey="", node_billing_direction="nic_bidir_rx_plus_tx",
                             over_limit_action="alert"), 201)
        nid = data["id"]
        issued = self.api.call("POST", f"/nodes/{nid}/enroll-token", {}, 201)
        token = issued["token"]
        if getattr(self.options, "embedded_agents", None) is not None and name == "ingress":
            for arch in ("amd64", "arm64"):
                artifact = f"relvo-agent-linux-{arch}"
                for filename in (artifact, artifact + ".sha256"):
                    expected = (self.options.embedded_agents / filename).read_bytes()
                    for allowed in (False, True):
                        with contextlib.closing(http.client.HTTPSConnection(LO, self.panel_port, context=self.api.context, timeout=15)) as conn:
                            conn.request("GET", "/install/" + filename, headers={"Authorization": "Bearer " + token} if allowed else {})
                            reply = conn.getresponse()
                            content = reply.read()
                            assert reply.status == (200 if allowed else 404), f"embedded package HTTP {reply.status}"
                            if allowed:
                                assert content == expected, f"incorrect embedded bytes for {filename}"
                expected_digest = (self.options.embedded_agents / (artifact + ".sha256")).read_text().strip()
                assert hashlib.sha256((self.options.embedded_agents / artifact).read_bytes()).hexdigest() == expected_digest
            emit("PASS unauthorized embedded downloads rejected; both authenticated Agent binaries and sidecars match")
        assert f"base='{self.api.origin}'" in issued["install_command"]
        assert token not in issued["install_command"]
        path = self.root / name
        state = path / "state"
        state.mkdir(parents=True)
        cfg = path / "agent.toml"
        cap = "" if max_offline_secs is None else f"max_offline_secs = {int(max_offline_secs)}\n"
        cfg.write_text(cap + f'panel_public_key_hex = "{self.public_key}"\n'
                       f'[enroll]\nbase_url = "{self.api.origin}"\n'
                       f'[identity]\nstate_dir = "{state}"\n' +
                       "".join(f'[[tunnel_listens]]\nscheme = "{k}"\nlisten_addr = "{TARGET}:{p}"\n' for k,p in ports.items()))
        node = self.nodes[name] = dict(name=name, id=nid, config=cfg, state=state, ports=ports)
        if name == "ingress":  # Exercise enrollment from the startup token file.
            (state / "enroll_token.txt").write_text(token)
            p = self.start_node(node)
            wait_until(f"real enrollment of {name}", lambda:
                       process_alive(p, name) and (state / "node_id.txt").is_file())
            self.children.stop(p)
        else:  # Actual user-facing stdin-only join: no service manager or token file.
            subprocess.run([self.options.agent, "enroll", "--config", cfg, "--token-stdin"],
                           cwd=path, env=self.children.environment(), text=True, input=token + "\n",
                           capture_output=True, check=True, timeout=40)
            assert not (state / "enroll_token.txt").exists()
        assert (state / "node_id.txt").read_text().strip() == nid and (state / "ca.pem").is_file()
        assert (state / "agent_endpoints.txt").read_text().splitlines() == [self.endpoint]
        assert (self.root / "ca.pem").read_text().strip() not in (state / "ca.pem").read_text()
        (state / "enroll_token.txt").unlink(missing_ok=True)
        self.start_node(node)
        return node

    def start_node(self, node):
        p = self.children.run(node["name"], [self.options.agent, "--config", node["config"]])
        node["process"] = p
        return p

    def group(self, name, role, members):
        g = self.api.call("POST", "/node-groups", dict(name=name, role=role, billing_direction="both_sum",
                          multiplier_mode="ingress_only", multiplier_bps=10000, allow_private_targets=True), 201)
        self.members(g["id"], members)
        return g["id"]

    def members(self, group, members):
        self.api.call("PUT", f"/node-groups/{group}/members", {
            "members": [{"group_id": group, "node_id": n["id"]} for n in members]})

    @staticmethod
    def hops(paths):
        hops = []
        for i,(n, kind) in enumerate(paths):
            hops.append(dict(node_id=n["id"], hop_index=i, scheme=kind,
                             endpoint=f'{TARGET}:{n["ports"][kind]}',
                             server_name=n["id"].replace("-", "") + ".node.relvo.internal"))
        return hops

    def make_route(self, paths, pinned, target_port=None, protocol="tcp", *, group=None, listen_ip=LO, target_host=TARGET):
        hops = self.hops(paths)
        req = dict(workspace_id=self.workspace, ingress_group_id=group or self.ingress, remark="signed-tunnel-fixture",
                   protocol=protocol, direction="forward", matcher_type="port", matcher_value=str(self.user_port),
                   listen_port_start=self.user_port, listen_port_end=self.user_port,
                   targets=[dict(host=target_host, port=target_port or self.echo.port, allow_private_lan=True)], hops=hops)
        if listen_ip is not None:
            req["listen_ip_override"] = listen_ip
        if pinned:
            req["pinned_ingress_node_id"] = pinned["id"]
        return self.api.call("POST", "/routes", req, 201)["id"]

    def statuses(self, route, names, prior=None):
        keys = {n["id"] for n in names}
        last = {}
        def check():
            rows = self.api.call("GET", f"/routes/{route}/status")
            last.clear()
            last.update({r["node_id"]: (r["state"], r["applied_version"]) for r in rows})
            return bool(keys) and all(last.get(k, (None, 0))[0] == "synced" and
                                      last[k][1] > (prior or {}).get(k, 0) for k in keys)
        try:
            wait_until("all addressed nodes explicitly report synced", check)
        except AssertionError as exc:
            readable = {n["name"]: last.get(n["id"], ("no status", 0)) for n in names}
            raise AssertionError(f"{exc}: {readable}") from exc

    def verify(self, route, ingress, path):
        self.statuses(route, [ingress] + [n for n,_ in path])
        # During a membership change, an Agent can atomically republish its
        # listener between reading /proc/pid/fd and /proc/pid/net/tcp.
        wait_until("real user ingress listener", lambda: self.user_port in owned_listeners(ingress["process"]))
        for n, kind in path:
            wait_until("tunnel listener on " + n["name"], lambda n=n, kind=kind:
                       n["ports"][kind] in owned_listeners(n["process"]))
            assert self.user_port not in owned_listeners(n["process"]), f'unexpected ingress on {n["name"]}'
        wait_until("full challenge/response through the actual route", lambda: self.echo.probe(self.user_port))
        emit("PASS: " + ingress["name"] + " -> " + (" -> ".join(k + ":" + n["name"] for n,k in path) or "direct target")
             + "; 32768 request bytes / 48441 independent reply bytes; verified socket ownership")

    def closed(self, node):
        wait_until("old user listener removed", lambda: self.user_port not in owned_listeners(node["process"]))

    def delete(self, route, node):
        self.api.call("DELETE", f"/routes/{route}", status=204)
        self.closed(node)

    def run(self):
        self.panel()
        if self.options.source_audit:
            from signed_tunnel_fixture.source_audit import exercise
            exercise(self)
            return
        a, b, c, d, new = [self.setup_node(x) for x in ["ingress", "relay-a", "relay-b", "egress", "standby"]]
        self.ingress = self.group("entries", "ingress", [a])
        self.group("relays", "relay", [b, c])
        self.group("exits", "egress", [d])
        # A new cluster must distribute its initial signed CRL through the
        # real control plane, even when its revocation list is empty.
        for n in self.nodes.values():
            wait_until("first authenticated control session and signed CRL for " + n["name"],
                       lambda n=n: process_alive(n["process"], n["name"]) and
                       (n["state"] / "crl-wire.json").is_file())
        emit("PASS: five real, independently enrolled node identities received the panel-signed initial CRL")
        self.control_port = self.alloc()
        self.api.call("PUT", "/settings/agent", {"host": LO, "port": self.control_port})
        wait_until("each Agent persisted the signed control address update", lambda:
                   all((node["state"] / "agent_endpoints.txt").read_text().splitlines() == [self.endpoint]
                       for node in self.nodes.values()))
        emit("PASS: five live Agents persisted the signed control address independently of the Web origin")
        if self.options.shared_sni:
            from signed_tunnel_fixture.sni import exercise
            exercise(self, a)
        if self.options.shared_udp:
            from signed_tunnel_fixture.udp import exercise
            exercise(self, a, [(b, "tls"), (c, "wss"), (d, "tls")])
        if self.options.offline_seconds:
            from signed_tunnel_fixture.outage import exercise
            exercise(self, a, [(b, "tls"), (c, "wss"), (d, "tls")], self.options.offline_seconds)
        for kind in ["tls","wss"]:
            path = [(d,kind)]
            route = self.make_route(path, a)
            self.verify(route, a, path)
            self.delete(route, a)
        path = [(b,"tls"),(c,"wss"),(d,"tls")]
        route = self.make_route(path, a)
        self.verify(route, a, path)
        # Replaying the locally persisted signed state must not reinterpret roles.
        assert (c["state"] / "snapshot.wal").stat().st_size > 0
        self.panel_process.send_signal(signal.SIGSTOP)
        try:
            self.children.stop(c["process"])
            self.start_node(c)
            wait_until("signed WAL restores data plane while the panel is paused",
                       lambda: process_alive(c["process"], "restarted relay") and self.echo.probe(self.user_port))
        finally:
            self.panel_process.send_signal(signal.SIGCONT)
        self.verify(route, a, path)
        emit("PASS: relay restart forwards using its signed WAL while the real panel is paused")
        self.delete(route, a)
        route = self.make_route(path, None)
        self.verify(route, a, path)
        # Both group ingress processes would contend for the same listen IP in a
        # single namespace. Keep only one live during the two-member expansion;
        # this tests the signed membership transition, not simultaneous LB.
        self.children.stop(new["process"])
        self.members(self.ingress, [a,new])
        self.verify(route, a, path)
        prior = {b["id"]: self.api.call("GET", "/nodes/" + b["id"])["config_version"]}
        self.members(self.ingress, [new])
        self.closed(a)
        self.start_node(new)
        self.statuses(route, [b], prior)
        self.verify(route, new, path)
        emit("PASS: group membership replacement revoked old ingress; new member forwards")
        self.delete(route, new)
        if self.options.concurrent_group:
            self.concurrent_group(a, new, path)

    def independent_groups(self, primary, secondary, second):
        # The previous membership replacement left only secondary in self.ingress.
        # Each target listens in its own isolated stack and has a unique challenge.
        group = self.group("primary-only", "ingress", [primary])
        with contextlib.closing(Echo(sock=stream(second.net), port=self.alloc())) as other:
            first_id = self.make_route([], None, group=group, listen_ip=None)
            second_id = self.make_route([], None, target_port=other.port, listen_ip=None)
            self.statuses(first_id, [primary])
            self.statuses(second_id, [secondary])
            for proc in (primary["process"], second):
                assert self.user_port in owned_listeners(proc, wildcard_v4=True)
            before = self.echo.calls, other.calls
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
                for _ in range(4):
                    barrier = threading.Barrier(2)
                    left = workers.submit(self.echo.probe, self.user_port, barrier=barrier)
                    right = workers.submit(other.probe, second.client_port, barrier=barrier)
                    assert left.result() and right.result(), "incorrect response on shared port"
            assert (self.echo.calls, other.calls) == (before[0] + 4, before[1] + 4)
            self.delete(first_id, primary)
            assert other.probe(second.client_port), "removing one route interrupted the other"
            self.delete(second_id, {"process": second})
            emit(f"PASS: two independent ingress groups bound 0.0.0.0:{self.user_port} in distinct stacks; "
                 f"four simultaneous pairs reached separate targets {self.echo.port} and {other.port}; "
                 "deleting the first route left the second live")
        self.api.call("DELETE", f"/node-groups/{group}", status=204)

    def concurrent_group(self, primary, secondary, path):
        # Two real agents can now each bind *the same* configured user port.
        # Bridges merely transport opaque streams between isolated namespaces;
        # downstream agents still authenticate the real upstream mTLS identity.
        self.children.stop(secondary["process"])
        first, scheme = path[0]
        with Peer(self, secondary, first["ports"][scheme]) as second:
            self.independent_groups(primary, secondary, second)
            self.members(self.ingress, [primary, secondary])
            route = self.make_route(path, None)
            self.statuses(route, [primary,secondary] + [n for n,_ in path])
            assert self.user_port in owned_listeners(primary["process"])
            assert self.user_port in owned_listeners(second)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
                checks = [workers.submit(wait_until, "independent ingress challenge/response",
                                         lambda p=p: self.echo.probe(p)) for p in (self.user_port,second.client_port)]
                assert all(check.result() for check in checks)
            emit("PASS: two live group ingress agents in distinct network stacks both forward via the three real mTLS hops")
            # Simulate ordinary loss of only the second node's control link.
            # Its signed WAL/offline policy continues serving before revocation.
            second.isolate_control()
            wait_until("offline secondary still authorized before removal", lambda: self.echo.probe(second.client_port))
            previous = self.api.call("GET", "/nodes/" + first["id"])["config_version"]
            self.members(self.ingress, [primary])
            self.statuses(route, [first], {first["id"]: previous})
            wait_until("remaining group member still forwards", lambda: self.echo.probe(self.user_port))
            assert self.user_port in owned_listeners(second), "offline member no longer listening; inconclusive"
            before = self.echo.calls
            for _ in range(2):
                try:
                    delivered = self.echo.probe(second.client_port)
                except (ConnectionError, TimeoutError):
                    delivered = False
                assert not delivered, "removed offline member should no longer reach the target"
            assert self.echo.calls == before
            emit("PASS: first hop denies new data from the removed offline member while the retained member still forwards")
            self.delete(route, primary)

    def close(self):
        self.children.close()
        if self.echo:
            self.echo.close()


def main():
    opts = args()
    if not __debug__:
        raise SystemExit("refusing to run with Python assertions disabled")
    if opts.concurrent_group and not hasattr(os, "setns"):
        raise SystemExit("--concurrent-group requires Python >= 3.12 with os.setns")
    for path in (opts.panel, opts.agent):
        if not os.access(path, os.X_OK):
            raise SystemExit("binary missing or not executable: " + str(path))
    if opts.parent_netns_fd is None:
        if not shutil.which("unshare"):
            raise SystemExit("requires unshare to isolate its network")
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            # A privileged CI fallback must not enter another user namespace:
            # mapped root loses DAC access to a runner-owned private checkout.
            # Isolate the network in both cases; the child verifies the parent
            # namespace descriptor and requires an isolated lo-only stack.
            namespace = ["unshare", "--net"] if os.geteuid() == 0 else [
                "unshare", "--user", "--map-root-user", "--net",
            ]
            sys.exit(subprocess.call([*namespace, "--", sys.executable, "-B",
                                      str(Path(__file__).resolve()), *sys.argv[1:], "--parent-netns-fd",
                                      str(parent)], pass_fds=(parent,)))
        finally:
            os.close(parent)
    configure_loopback(opts.parent_netns_fd)
    opts.isolated_netns = os.stat("/proc/self/ns/net").st_ino
    opts.panel, opts.agent = opts.panel.resolve(), opts.agent.resolve()
    if opts.embedded_agents is not None:
        opts.embedded_agents = opts.embedded_agents.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-signed-tunnel-") as directory:
        fixture = Fixture(opts, Path(directory))
        try:
            fixture.run()
        finally:
            fixture.close()


if __name__ == "__main__":
    main()
