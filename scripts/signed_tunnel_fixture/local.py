"""Native Linux harness primitives. All services live in the caller's new network namespace."""
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path

LO = "127.0.0.1"
TARGET = "198.18.0.1"  # RFC 2544; reachable only on this test's lo.
ADMIN = "operator@example.test"


def configure_loopback(parent_fd):
    # The launcher opens its actual netns and passes the fd through unshare.
    # An arbitrary integer/argument (or a different kind of fd) cannot turn
    # this guard into a no-op. Do not pass the namespace handle on to binaries.
    try:
        parent = os.fstat(parent_fd).st_ino
        if os.readlink(f"/proc/self/fd/{parent_fd}") != f"net:[{parent}]":
            raise RuntimeError("invalid launcher network-namespace descriptor")
        if os.stat("/proc/self/ns/net").st_ino == parent:
            raise RuntimeError("refusing to modify the caller's network namespace")
    finally:
        os.close(parent_fd)
    interfaces = {x.split(":")[0].strip() for x in Path("/proc/net/dev").read_text().splitlines()[2:]}
    if interfaces != {"lo"}:
        raise RuntimeError("the isolated test namespace must contain lo only")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # Bring up *this namespace's* lo and add an isolated RFC 2544 host;
        # same interface ioctls as ifconfig, without iproute2/CAPs on the host.
        fcntl.ioctl(sock, 0x8914, struct.pack("16sH22x", b"lo", 0x9))
        fcntl.ioctl(sock, 0x8916, struct.pack("16sH2x4s16x", b"lo:relvo", socket.AF_INET,
                                             socket.inet_aton(TARGET)))


def free_port(host=LO):
    with socket.socket() as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def wait_until(label, predicate, seconds=25):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            out = predicate()
            if out:
                return out
        except (ConnectionError, TimeoutError, http.client.RemoteDisconnected, ssl.SSLEOFError) as exc:
            last = type(exc).__name__
        time.sleep(0.12)
    raise AssertionError(f"timed out: {label}" + (f" ({last})" if last else ""))


def tls_material(root, *, days=1):
    """An independent, local operator CA for HTTPS enrollment only. WSS uses the private panel CA."""
    def openssl(*args, data=None):
        return subprocess.run(["openssl", *args], cwd=root, input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", str(days), "-subj", "/CN=Relvo ephemeral test issuer",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=local panel", "-keyout", "https.key", "-out", "server.csr")
    (root / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                   "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:left.sni.test,DNS:right.sni.test\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", str(days), "-sha256", "-extfile", "leaf.ext", "-out", "https.pem")
    pub = openssl("pkey", "-in", "https.key", "-pubout", "-outform", "DER")
    return hashlib.sha256(pub).hexdigest()


class Api:
    def __init__(self, root, port):
        self.port = port
        self.context = ssl.create_default_context(cafile=str(root / "ca.pem"))
        self.cookies = {}
        self.origin = f"https://{LO}:{port}"

    def call(self, method, suffix, body=None, status=200, *, timeout=4):
        conn = http.client.HTTPSConnection(LO, self.port, context=self.context, timeout=timeout)
        headers = {"Origin": self.origin, "Content-Type": "application/json"}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            headers["x-csrf-token"] = self.cookies["relvo_csrf"]
        try:
            conn.request(method, "/api/v1" + suffix, json.dumps(body).encode() if body is not None else None, headers)
            r = conn.getresponse()
            content = r.read()
            if r.status != status:
                # Only error code/field: never print a token, password or cookie.
                try:
                    err = json.loads(content).get("error", {})
                    detail = [err.get("code"), err.get("message"), err.get("details", {}).get("field")]
                except (ValueError, AttributeError):
                    detail = []
                raise AssertionError(f"{method} {suffix}: HTTP {r.status}, expected {status}; {detail}")
            for k, v in r.getheaders():
                if k.lower() == "set-cookie":
                    name, value = v.split(";", 1)[0].split("=", 1)
                    self.cookies[name] = value
            if r.status >= 400:
                return json.loads(content)
            if suffix == "/backup/export":
                assert r.getheader("Content-Type") == "application/octet-stream"
                return content
            return json.loads(content)["data"] if content else None
        finally:
            conn.close()


class Processes:
    def __init__(self, root):
        self.root, self.children = root, []

    def environment(self):
        env = {k: v for k, v in os.environ.items() if k.lower() not in
               {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}}
        env.update(TOKIO_WORKER_THREADS="2", SSL_CERT_FILE=str(self.root / "ca.pem"),
                   RUST_LOG="relvo_agent=info,relvo_panel_core=info,warn", NO_PROXY="*")
        return env

    def run(self, label, args, pass_fds=()):
        env = self.environment()
        with (self.root / (label + ".log")).open("ab") as log:
            p = subprocess.Popen(args, cwd=self.root, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                 pass_fds=pass_fds)
        self.children.append(p)
        return p

    @staticmethod
    def stop(p):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(4)
            except subprocess.TimeoutExpired:
                p.kill()
        p.wait()

    def close(self):
        for p in reversed(self.children):
            self.stop(p)


def process_alive(p, label):
    if p.poll() is not None:
        raise AssertionError(f"{label} terminated with {p.returncode}")
    return True


def owned_listeners(p, *, wildcard_v4=False):
    process_alive(p, "agent")
    owned = set()
    for fd in Path(f"/proc/{p.pid}/fd").iterdir():
        try:
            dst = os.readlink(fd)
        except FileNotFoundError:
            continue
        if dst.startswith("socket:["):
            owned.add(dst[8:-1])
    ports = set()
    for table in ("tcp", "tcp6"):
        for line in Path(f"/proc/{p.pid}/net/{table}").read_text().splitlines()[1:]:
            fields = line.split()
            if wildcard_v4 and not fields[1].startswith("00000000:"):
                continue
            if fields[3] == "0A" and fields[9] in owned:
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return ports


class Echo:
    """Respond with an independently generated challenge so an ingress-only echo cannot pass."""
    def __init__(self, *, sock=None, port=0):
        self.challenge = secrets.token_bytes(32768)
        self.response = secrets.token_bytes(48441)
        self.calls = 0
        self.sock = sock or socket.socket()
        self.sock.bind((TARGET, port))
        self.port = self.sock.getsockname()[1]
        self.sock.listen()
        self.sock.settimeout(.15)
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @staticmethod
    def read(sock, length):
        out = bytearray()
        while len(out) < length:
            part = sock.recv(length - len(out))
            if not part:
                break
            out.extend(part)
        return bytes(out)

    def _serve(self):
        while not self.closed.is_set():
            try:
                c, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with c, contextlib.suppress(OSError):
                c.settimeout(3)
                if self.read(c, len(self.challenge)) == self.challenge:
                    self.calls += 1
                    c.sendall(self.response)

    def probe(self, port, *, barrier=None):
        previous = self.calls
        with socket.create_connection((LO, port), 1.0) as c:
            c.settimeout(3)
            if barrier is not None:
                barrier.wait(timeout=3)
            c.sendall(self.challenge)
            data = self.read(c, len(self.response))
        return data == self.response and self.calls > previous

    def close(self):
        self.closed.set()
        self.sock.close()
        self.thread.join(2)
