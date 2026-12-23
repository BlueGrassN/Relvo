#!/usr/bin/env python3
"""Real Panel/Agent DNS reload acceptance, in isolated Linux namespaces.

Requires python3, openssl, unshare and bubblewrap. Build native Linux binaries,
then run:
  python3 scripts/test-dns-reload.py --panel TARGET/debug/relvo-panel --agent TARGET/debug/relvo-agent

The synthetic resolv.conf is bind-mounted only in a private mount namespace.
The host network, resolver configuration and trust stores are never modified.
"""
import argparse
import ipaddress
import os
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from signed_tunnel_fixture.local import LO, TARGET, configure_loopback, process_alive, wait_until


NAME = "dns-target.example.test"
QUESTION = b"".join(bytes([len(label)]) + label.encode() for label in NAME.split(".")) + b"\0"


class Resolver:
    def __init__(self, ip):
        self.count = 0
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, 53))
        self.sock.settimeout(0.2)
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def run(self):
        while not self.stop.is_set():
            try:
                request, address = self.sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            if request[12:12 + len(QUESTION)].lower() != QUESTION:
                continue
            self.count += 1
            question = request[12:16 + len(QUESTION)]
            kind, cls = struct.unpack("!HH", question[-4:])
            answer = b""
            if kind == 1 and cls == 1:
                # A record with one-second TTL; AAAA receives NOERROR/NODATA.
                answer = struct.pack("!HHHIH", 0xc00c, 1, 1, 1, 4) + ipaddress.ip_address(TARGET).packed
            response = request[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
            self.sock.sendto(response + question + answer, address)

    def close(self):
        self.stop.set()
        self.sock.close()
        self.worker.join(1)


def exercise(options):
    # The preceding launcher validates and configures the fresh network
    # namespace. Refuse to write unless the exact isolated file is mounted.
    interfaces = {line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}
    config = Path("/etc/resolv.conf")
    st = config.stat()
    if (interfaces != {"lo"}
            or os.stat("/proc/self/ns/mnt").st_ino == options.parent_mount
            or (st.st_dev, st.st_ino) != tuple(options.shadow_identity)
            or not config.read_text().startswith("nameserver 127.0.0.1\n")):
        raise RuntimeError("refusing to alter non-fixture DNS settings")
    for key in list(os.environ):
        if key.lower().endswith("_proxy") or key.startswith(("RELVO_", "FAKETIME", "LD_PRELOAD")):
            del os.environ[key]
    with tempfile.TemporaryDirectory(prefix="relvo-dns-reload-") as temp:
        os.environ.update(HOME=temp, TMPDIR=temp, XDG_CONFIG_HOME=temp, NO_PROXY="*",
                          PYTHONDONTWRITEBYTECODE="1")
        fixture = runpy.run_path(str(Path(__file__).with_name("test-signed-tunnel.py")))["Fixture"]
        panel = fixture(options, Path(temp))
        first, second = Resolver(LO), Resolver("127.0.0.2")
        try:
            panel.panel()
            agent = panel.setup_node("ingress")
            panel.ingress = panel.group("entry", "ingress", [agent])
            route = panel.make_route([], agent, target_host=NAME)
            panel.statuses(route, [agent])
            process = agent["process"]

            def probe():
                try:
                    return panel.echo.probe(panel.user_port)
                except OSError:
                    return False

            wait_until("initial DNS forwarding", probe)
            assert first.count > 0 and second.count == 0
            # First demonstrate the last-good configuration survives a
            # temporarily empty resolv.conf (e.g. an interrupted replacement).
            config.write_text("# temporary missing nameserver\n")
            time.sleep(2)
            old_queries = first.count
            wait_until("last-good resolver still forwards", lambda: probe() and first.count > old_queries)
            # Then switch resolvers and remove the old upstream, with no
            # changes to the rule, Agent process, or Panel process.
            config.write_text("nameserver 127.0.0.2\noptions timeout:1 attempts:1\n")
            first.close()
            wait_until("replacement DNS restores forwarding",
                       lambda: probe() and second.count > 0 and process_alive(process, "ingress"),
                       seconds=15)
            assert agent["process"] is process
            print(f"PASS: same Agent forwarded through reloaded DNS, new upstream queries={second.count}", flush=True)
        finally:
            panel.close()
            first.close()
            second.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument("--agent", type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--shadow", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--parent-mount", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--shadow-identity", type=int, nargs=2, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not __debug__:
        parser.error("enable Python assertions")
    script = str(Path(__file__).resolve())
    command = [sys.executable, "-B", script, "--panel", str(options.panel), "--agent", str(options.agent)]
    if options.shadow_identity is not None:
        exercise(options)
        return
    if options.parent_netns_fd is None:
        with tempfile.TemporaryDirectory(prefix="relvo-resolv-") as temp:
            shadow = Path(temp) / "resolv.conf"
            shadow.write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
            fd = os.open("/proc/self/ns/net", os.O_RDONLY)
            try:
                sys.exit(subprocess.call([
                    "unshare", "--user", "--map-root-user", "--net", "--", *command,
                    "--parent-netns-fd", str(fd), "--shadow", str(shadow),
                ], pass_fds=(fd,), timeout=120))
            finally:
                os.close(fd)
    configure_loopback(options.parent_netns_fd)
    if options.shadow is None:
        parser.error("missing isolated resolver file")
    st = options.shadow.stat()
    sys.exit(subprocess.call([
        "bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
        "--tmpfs", "/tmp", "--bind", str(options.shadow), "/etc/resolv.conf", "--", *command,
        "--parent-mount", str(os.stat("/proc/self/ns/mnt").st_ino),
        "--shadow-identity", str(st.st_dev), str(st.st_ino),
    ], timeout=120))


if __name__ == "__main__":
    main()
