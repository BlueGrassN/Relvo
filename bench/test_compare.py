"""Small driver integration tests with local test doubles; execute inside the fixture."""

import asyncio
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import tomllib
import uuid

from compare import LO, TARGET, exchange, require_namespace

if not __debug__:
    raise ValueError("benchmark self-tests require Python assertions; disable optimization")

HERE = Path(__file__).resolve()


def address(text):
    host, port = text.split(":")
    return host, int(port)


async def relay(reader, writer, upstream):
    remote, outbound = await asyncio.open_connection(*upstream, local_addr=(LO, 0))

    async def pump(source, dest):
        while block := await source.read(65536):
            dest.write(block)
            await dest.drain()
        dest.write_eof()

    try:
        await asyncio.gather(pump(reader, outbound), pump(remote, writer))
    finally:
        outbound.close()
        writer.close()


async def double(name, args):
    require_namespace()
    # Check both version probes and forwarding processes.
    assert not {"HTTP_PROXY", "https_proxy", "all_proxy", "No_Proxy"}.intersection(os.environ)
    flag = {"realm": "-v", "frps": "-v", "frpc": "-v", "gost": "-V"}.get(name, "--version")
    if args == [flag]:
        print(f"{name} test double")
        return
    if name == "gost":
        assert args[0].startswith("-L=tcp://")
        listener, upstream = map(address, args[0][9:].split("/"))
    elif name == "realm":
        assert args[::2] == ["-l", "-r"]
        listener, upstream = map(address, args[1::2])
    else:
        flag, path = args
        cfg = tomllib.loads(Path(path).read_text())
        if name == "relvo":
            rule, = cfg["rules"]
            assert flag == "--config" and rule["protocol"] == "tcp"
            assert uuid.UUID(cfg["local_node"]) != uuid.UUID(rule["id"])
            listener, upstream = address(rule["listen"]), (rule["target_host"], rule["target_port"])
        elif name == "frps":
            assert flag == "-c" and cfg["bindAddr"] == LO
            proxy, = tomllib.loads(Path("frpc.toml").read_text())["proxies"]
            listener, upstream = (cfg["proxyBindAddr"], proxy["remotePort"]), (LO, cfg["bindPort"])
        elif name == "frpc":
            proxy, = cfg["proxies"]
            assert flag == "-c" and proxy["type"] == "tcp"
            listener, upstream = (cfg["serverAddr"], cfg["serverPort"]), (proxy["localIP"], proxy["localPort"])
        elif flag == "--server":
            service = cfg["server"]["services"]["bench"]
            listener, upstream = address(service["bind_addr"]), address(cfg["server"]["bind_addr"])
        else:
            assert name == "rathole" and flag == "--client"
            listener = address(cfg["client"]["remote_addr"])
            upstream = address(cfg["client"]["services"]["bench"]["local_addr"])
    assert listener[0] == LO
    server_side = name == "frps" or args[0] == "--server"
    assert upstream[0] == (LO if server_side else TARGET)

    fault_active = False

    async def handle(reader, writer):
        nonlocal fault_active
        if not fault_active:
            # Phase flag: faults apply only to measured rounds, never to
            # the ready() probe. ready() is the only pre-round client of
            # the front port (compare.py's fixture challenge goes directly
            # to the echo backend), and the backend is already listening
            # when tools start, so this first connection is the probe:
            # relay it unfaulted, then activate faults for later rounds.
            fault_active = True
            await relay(reader, writer, upstream)
            return
        fault = os.getenv("BENCH_DOUBLE_FAULT")
        if fault == "stall":
            Path(os.environ["BENCH_DOUBLE_PID"]).write_text(str(os.getpid()))
            # Both smoke blocks fit in the default window. The client
            # needs their echoes before FIN, so don't wait for EOF here.
            try:
                await reader.readexactly(2 * 1024)
            finally:
                writer.close()
            return
        if not fault:
            await relay(reader, writer, upstream)
            return
        while block := await reader.read(65536):
            if fault == "rewrite":
                await exchange(upstream, (b"!" * len(block),))
            writer.write(b"!" * len(block) if fault == "corrupt" else block)
            await writer.drain()
        writer.close()

    if os.getenv("BENCH_DOUBLE_FAULT") == "hang":
        # Live but never listening: ready() must surface TimeoutError.
        await asyncio.sleep(3600)

    async with await asyncio.start_server(handle, *listener) as server:
        await server.serve_forever()


def smoke():
    require_namespace()
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, PATH=tmp, HTTP_PROXY="unused", https_proxy="unused",
                   all_proxy="unused", No_Proxy="unused")
        for name in ("relvo", "realm", "gost", "frps", "frpc", "rathole"):
            exe = Path(tmp, name)
            argv = shlex.join([sys.executable, str(HERE), name])
            exe.write_text(f'#!/bin/sh\nexec {argv} "$@"\n')
            exe.chmod(0o700)

        def run(*args, failure=None, **overrides):
            result = subprocess.run([sys.executable, HERE.with_name("compare.py"), "--smoke", *args],
                                    env=env | overrides, text=True, capture_output=True, timeout=30)
            if failure:
                assert result.returncode and failure in result.stderr, (result.stdout, result.stderr)
            else:
                assert result.returncode == 0, (result.stdout, result.stderr)
            return result.stdout

        output = run()
        for name in ("relvo", "realm", "gost", "frp", "rathole"):
            # Smoke workload: 2 streams x 2 exchanges x 1024 B = 4096 B/round.
            # The pipelined driver runs 1 warmup round (excluded from the
            # summary) plus MEASURED_ROUNDS measured rounds per tool.
            assert output.count(f"{name} warmup verified_sent=4096 B verified_echo=4096 B") == 1
            assert output.count(f"{name} verified_sent=4096 B verified_echo=4096 B") == 3
            assert f"{name} summary rounds=3 warmup_rounds=1 window=8" in output
            assert f"{name} summary" in output and "median_round_trip_payload_rate=" in output
            assert "min_round_trip_payload_rate=" in output
        run("--tool", "realm", RELVO_TEST_NETNS="", failure="matching RELVO_TEST_NETNS")
        run("--tool", "realm", RELVO_TEST_NETNS="net:[wrong]", failure="matching RELVO_TEST_NETNS")
        run("--tool", "realm", BENCH_DOUBLE_FAULT="shortcut", failure="owned backend received 0 B")
        run("--tool", "realm", BENCH_DOUBLE_FAULT="corrupt", failure="echo payload mismatch")
        run("--tool", "realm", BENCH_DOUBLE_FAULT="rewrite", failure="owned backend stream payload mismatch")
        pidfile = Path(tmp, "stalled.pid")
        # The ready() probe is relayed unfaulted. In warmup, the double
        # consumes one smoke stream and closes without echoing, so the
        # client sees IncompleteReadError rather than a readiness timeout.
        run("--tool", "realm", BENCH_DOUBLE_FAULT="stall", BENCH_DOUBLE_PID=str(pidfile), failure="IncompleteReadError")
        assert not Path("/proc", pidfile.read_text()).exists(), "stalled child survived cleanup"
        # A live process that never listens is different: unfaulted probes
        # get connection-refused, so ready() still surfaces TimeoutError.
        run("--tool", "realm", BENCH_DOUBLE_FAULT="hang", failure="TimeoutError")
        Path(tmp, "frpc").unlink()
        run("--tool", "frp", failure="requested executable missing from PATH: frpc")
    print("PASS: five forwarding doubles, isolated proxy settings, pipelined warmup+measured rounds, selection, namespace guards, shortcut, corruption, stall cleanup, hang timeout, missing peer")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        asyncio.run(double(sys.argv[1], sys.argv[2:]))
    else:
        smoke()
