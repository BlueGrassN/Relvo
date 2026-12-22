"""Single-name resolver inside the launcher's private mount and lo-only namespaces."""
import ipaddress
import os
from pathlib import Path
import socket
import struct
import subprocess
import threading

from signed_tunnel_fixture.local import TARGET

NAME = "diag-target.example.test"
QUESTION = b"".join(bytes([len(label)]) + label.encode() for label in NAME.split(".")) + b"\0"


def serve(root):
    if os.getpid() != 1 or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("resolver fixture requires isolated loopback")
    # Only shadow resolv.conf in the private namespace. The original file
    # stays untouched. All tasks and the bind disappear with the PID namespace.
    if any(" shared:" in line for line in Path("/proc/self/mountinfo").read_text().splitlines()):
        raise RuntimeError("resolver fixture requires private mount propagation")
    resolv = root / "resolver.conf"
    resolv.write_text("nameserver 127.0.0.1\noptions attempts:1 timeout:1\n")
    subprocess.run(["mount", "--bind", str(resolv), "/etc/resolv.conf"], check=True)
    answered = threading.Event()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 53))

    def run():
        while True:
            request, address = udp.recvfrom(2048)
            if len(request) < len(QUESTION) + 16 or request[12:12+len(QUESTION)].lower() != QUESTION:
                continue
            end = 16 + len(QUESTION)
            query = request[12:end]
            query_type, family = struct.unpack("!HH", query[-4:])
            if family != 1 or query_type not in (1, 28):
                continue
            answer = b""
            if query_type == 1:
                answer = struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + ipaddress.ip_address(TARGET).packed
                answered.set()
            header = request[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
            udp.sendto(header + query + answer, address)

    threading.Thread(target=run, daemon=True).start()
    return answered
