"""Foreground TCP forwarders. Ports come from the isolated namespace."""

import os
from pathlib import Path

LO = "127.0.0.1"
TARGET = "198.18.0.1"
PROGRAMS = {"relvo": ("relvo",), "realm": ("realm",), "gost": ("gost",),
            "frp": ("frps", "frpc"), "rathole": ("rathole",)}
VERSION_FLAG = {"realm": "-v", "gost": "-V", "frps": "-v", "frpc": "-v"}


def forwarder_env():
    """Keep the host proxy out of the loopback-only fixture, including frpc control."""
    proxy_names = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    return {key: value for key, value in os.environ.items() if key.lower() not in proxy_names}


def commands(tool, directory: Path, front, control, backend):
    listen = f"{LO}:{front}"
    tunnel = f"{LO}:{control}"
    target = f"{TARGET}:{backend}"

    def config(name, text):
        path = directory / (name + ".toml")
        path.write_text(text.strip() + "\n", encoding="utf-8")
        return str(path)

    if tool == "relvo":
        cfg = config("relvo", f'''
local_node = "00000000-0000-4000-8000-000000000001"
[[rules]]
id = "00000000-0000-4000-8000-000000000002"
listen = "{listen}"
target_host = "{TARGET}"
target_port = {backend}
allow_private_lan = true
protocol = "tcp"
''')
        return [["relvo", "--config", cfg]]
    if tool == "realm":
        return [["realm", "-l", listen, "-r", target]]
    if tool == "gost":
        return [["gost", f"-L=tcp://{listen}/{target}"]]
    if tool == "frp":
        server = config("frps", f'''
bindAddr = "{LO}"
bindPort = {control}
proxyBindAddr = "{LO}"
''')
        client = config("frpc", f'''
serverAddr = "{LO}"
serverPort = {control}
loginFailExit = false
[[proxies]]
name = "bench"
type = "tcp"
localIP = "{TARGET}"
localPort = {backend}
remotePort = {front}
''')
        return [["frps", "-c", server], ["frpc", "-c", client]]
    if tool == "rathole":
        server = config("server", f'''
[server]
bind_addr = "{tunnel}"
[server.services.bench]
bind_addr = "{listen}"
token = "bench-local"
''')
        client = config("client", f'''
[client]
remote_addr = "{tunnel}"
[client.services.bench]
local_addr = "{target}"
token = "bench-local"
''')
        return [["rathole", "--server", server], ["rathole", "--client", client]]
    raise ValueError(f"unknown tool {tool}")
