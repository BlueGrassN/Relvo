"""A second private network stack for concurrent group ingress; opaque streams, no TLS termination."""
import contextlib
import os
import socket
import sys
import threading
from pathlib import Path

if __name__ == "__main__":
    from local import LO, TARGET, configure_loopback
else:
    from .local import LO, TARGET, configure_loopback, process_alive, wait_until


def stream(netns):
    # TCP sockets retain their owning namespace. Only the calling thread
    # briefly enters the other *fixture-owned* netns; it restores its
    # original namespace before performing I/O or spawning threads.
    if netns is None:
        return socket.socket()
    home = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    try:
        os.setns(netns, 0x40000000)  # CLONE_NEWNET
        try:
            return socket.socket()
        finally:
            os.setns(home, 0x40000000)
    finally:
        os.close(home)


class Bridge:
    """Byte transport between two fixed TCP endpoints on private lo interfaces only."""
    def __init__(self, at, listen_ns, to, target_ns):
        self.to, self.target_ns = to, target_ns
        self.stop = threading.Event()
        self.lock, self.peers = threading.Lock(), set()
        self.listener = stream(listen_ns)
        self.listener.bind(at)
        self.listener.listen()
        self.listener.settimeout(.15)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self.bridge, args=(client,), daemon=True).start()

    @staticmethod
    def copy(src, dst):
        try:
            while data := src.recv(65536):
                dst.sendall(data)
        except OSError:
            pass
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)

    def bridge(self, src):
        with src, stream(self.target_ns) as dst:
            with self.lock:
                if self.stop.is_set():
                    return
                self.peers.update([src,dst])
            try:
                dst.settimeout(3)
                dst.connect(self.to)
                dst.settimeout(None)
                back = threading.Thread(target=self.copy, args=(dst,src), daemon=True)
                back.start()
                self.copy(src,dst)
                back.join()
            except OSError:
                pass
            finally:
                with self.lock:
                    self.peers.difference_update([src,dst])

    def close(self):
        self.stop.set()
        self.listener.close()
        with self.lock:
            for s in self.peers:
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)
        self.thread.join(1)


class Peer:
    def __init__(self, fixture, agent, first_hop):
        self.f = fixture
        self.agent = agent
        self.bridges = []
        self.wrapper = None
        self.path = fixture.root / "net2"
        self.path.mkdir()
        self.client_port = fixture.alloc()
        self.ports = [("control", LO, fixture.control_port), ("first-hop", TARGET, first_hop)]

    def __enter__(self):
        self.net = None
        try:
            # Created inside the already-isolated outer fixture user+network
            # stack; never looks up or enters the caller's host namespace.
            outer = os.open("/proc/self/ns/net", os.O_RDONLY)
            try:
                self.wrapper = self.f.children.run("second-netns", [
                    "unshare", "--net", "--", sys.executable, "-B", str(Path(__file__).resolve()),
                    str(outer), str(self.path), str(self.f.options.agent), str(self.agent["config"])
                ], pass_fds=(outer,))
            finally:
                os.close(outer)
            wait_until("second native ingress namespace", lambda:
                       process_alive(self.wrapper, "second netns") and (self.path / "ready").exists())
            self.pid = self.wrapper.pid   # helper execs the actual agent in place
            self.net = os.open(f"/proc/{self.pid}/ns/net", os.O_RDONLY)
            if os.fstat(self.net).st_ino == os.stat("/proc/self/ns/net").st_ino:
                raise RuntimeError("expected distinct network stacks")
            for _, addr, port in self.ports:
                self.bridges.append(Bridge((addr,port), self.net, (addr,port), None))
            self.bridges.append(Bridge((LO,self.client_port), None, (LO,self.f.user_port), self.net))
            return self
        except BaseException:
            self.close()
            raise

    def poll(self):
        return self.wrapper.poll()

    def isolate_control(self):
        self.bridges.pop(0).close()

    def close(self):
        if self.wrapper:
            self.f.children.stop(self.wrapper)
        for bridge in reversed(self.bridges):
            bridge.close()
        self.bridges.clear()
        if self.net is not None:
            os.close(self.net)
            self.net = None

    def __exit__(self, *_):
        self.close()


if __name__ == "__main__":
    parent, directory, agent_path, config = sys.argv[1:]
    configure_loopback(int(parent))
    (Path(directory) / "ready").touch()
    os.execv(agent_path, [agent_path, "--config", config])
