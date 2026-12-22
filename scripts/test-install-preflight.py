#!/usr/bin/env python3
"""Test the repository installer in verification-only mode against a private HTTPS fixture.
No service manager, host changes, external endpoints or release keys. Never runs a package.
Run from any directory: python3 /path/to/Relvo/scripts/test-install-preflight.py
"""
import argparse
import hashlib
import http.server
import io
import os
import platform
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
from pathlib import Path

from signed_tunnel_fixture.local import tls_material
from signed_tunnel_fixture.join import run_join

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "install.sh"
COMMAND = SCRIPT.parent.parent / "crates/relvo-panel-core/src/services/node/join-command.sh"
TOKEN = "a1" * 32  # Synthetic token, confined to this process/fixture.


def verify_mirror(base, root, env, bodies, requests, arch_agent):
    # The mirror client only has the download and archive tools. The fixture's
    # certificate generation runs separately, outside this restricted PATH.
    tools = root / "mirror-tools"
    tools.mkdir()
    for tool in ("awk", "cat", "curl", "dirname", "gzip", "mkdir", "mktemp", "mv",
                 "od", "rm", "sh", "sha256sum", "tar", "tr", "uname", "wc"):
        (tools / tool).symlink_to(shutil.which(tool))
    client = dict(env, PATH=str(tools), RELVO_INSTALL_TOKEN=TOKEN)
    url = base + "/releases"
    manifest = "/releases/SHA256SUMS.txt"
    archive = "/releases/" + arch_agent + ".tar.gz"
    binary = bodies[arch_agent]
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w:gz") as tar:
        entry = tarfile.TarInfo("relvo-agent")
        entry.size = len(binary)
        tar.addfile(entry, io.BytesIO(binary))
    bodies[archive] = content.getvalue()
    digest = hashlib.sha256(bodies[archive]).hexdigest()
    line = f"{digest}  {arch_agent}.tar.gz\n".encode()

    def attempt(wanted, error=None, **overrides):
        requests.clear()
        result = subprocess.run(
            ["sh", SCRIPT, "--verify-only", "--mirror", url, "--component", "agent"],
            env=dict(client, **overrides), text=True, capture_output=True, timeout=15,
        )
        assert TOKEN not in result.stdout + result.stderr
        assert requests == wanted, requests
        assert not list(Path(env["TMPDIR"]).iterdir()), "left behind staged data"
        if error:
            assert result.returncode != 0 and error in result.stderr, result.stderr
        else:
            assert result.returncode == 0 and "no installation performed" in result.stdout, result.stderr

    attempt([], "download failed", CURL_CA_BUNDLE=str(root / "missing-ca.pem"))
    attempt([manifest], "download failed")
    bodies[manifest] = line * 2
    attempt([manifest], "SHA256SUMS.txt entry")
    bodies[manifest] = line
    attempt([manifest, archive])
    bodies[archive] += b"modified"
    attempt([manifest, archive], "sha256 mismatch")
    del bodies[archive]
    attempt([manifest, archive], "download failed")


def verify_release(release, base, root, env, bodies, requests):
    """Check the exact archives presented to both installer architecture branches."""
    subprocess.run([sys.executable, "-I", "-B", SCRIPT.parent.parent / "scripts/release-preflight.py",
                    "verify", "--release-dir", release], check=True, timeout=180)
    tools = root / "arch-tools"
    tools.mkdir()
    client = dict(env, PATH=str(tools) + os.pathsep + env["PATH"])
    for arch, machine in (("amd64", "x86_64"), ("arm64", "aarch64")):
        uname = tools / "uname"
        uname.write_text(f'#!/bin/sh\n[ "$1" = -m ] || exit 2\necho {machine}\n')
        uname.chmod(0o700)
        files = ["SHA256SUMS.txt"] + [
            f"{binary}-linux-{arch}.tar.gz" for binary in ("relvo", "relvo-panel", "relvo-agent")]
        wanted = ["/releases/" + name for name in files]
        for name, url in zip(files, wanted, strict=True):
            bodies[url] = (release / name).read_bytes()
        for flag, location in [("--mirror", base + "/releases"), ("--offline", release)]:
            requests.clear()
            reply = subprocess.run(["sh", SCRIPT, "--verify-only", "--component", "all", flag, location],
                                   env=client, capture_output=True, text=True, timeout=180)
            assert reply.returncode == 0 and "no installation performed" in reply.stdout, reply.stderr
            assert all("verified " + name + " against SHA256SUMS.txt" in reply.stdout for name in files[1:])
            assert requests == (wanted if flag == "--mirror" else []), requests
            assert not list(Path(env["TMPDIR"]).iterdir()), "left behind staged release data"
            print(f"PASS {arch} {flag} CLI, panel, bundled cache and Agent checked without execution")
        for url in wanted:
            del bodies[url]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", type=Path, help="also check a verified set of six real archives")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("installer checks require Python assertions")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    arch_agent = "relvo-agent-linux-" + arch
    bodies = {}
    requests = []
    for name in ("relvo", "relvo-panel", "relvo-agent", arch_agent):
        # Synthetic ELF prefix only: validates the format, never runnable.
        header = b"\x7fELF\x02\x01\x01" + b"\0"*9 + bytes([2, 0, 62 if arch == "amd64" else 183, 0])
        binary = header + ("fixture bytes only: " + name).encode()
        bodies[name] = binary
        bodies[name + ".sha256"] = hashlib.sha256(binary).hexdigest().encode()
    bodies["panel-ed25519.pub"] = b"12" * 32

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass
        def do_GET(self):
            name = "install.sh" if self.path == "/hidden/install.sh" else self.path.removeprefix("/hidden/install/")
            requests.append(name)
            if self.path.startswith("/releases/"):
                authorized = self.headers.get("Authorization") is None
            else:
                authorized = (self.path == "/hidden/install.sh" or self.path.startswith("/hidden/install/")) and self.headers.get("Authorization") == "Bearer " + TOKEN
            data = bodies.get(name) if authorized else None
            self.send_response(200 if data is not None else 404)
            self.send_header("Content-Length", str(len(data) if data is not None else 0))
            self.end_headers()
            if data is not None:
                self.wfile.write(data)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tls_material(root)
        stage = root / "stage"
        stage.mkdir()
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "https.pem", root / "https.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"https://127.0.0.1:{server.server_port}/hidden"
            env = {k: v for k, v in os.environ.items() if k.lower() not in {
                "http_proxy", "https_proxy", "all_proxy", "relvo_install_token", "relvo_enroll_token"}}
            env.update(TMPDIR=str(stage), CURL_CA_BUNDLE=str(root / "ca.pem"), NO_PROXY="*")

            # Observe the exact bootstrap and service TOML just before
            # --verify-only removes its private staging directory.
            tools = root / "tools"
            tools.mkdir()
            capture = root / "capture"
            capture.mkdir()
            observer = tools / "rm"
            observer.write_text("""#!/bin/sh
set -eu
for item in "$@"; do
  case "$item" in "$TMPDIR"/relvo-install.*)
    if [ -f "$item/agent.toml" ]; then
      cp -- "$item/agent.toml" "$CAPTURE/"
    fi;;
  esac
done
exec "$SYSTEM_RM" "$@"
""")
            observer.chmod(0o700)
            env.update(CAPTURE=str(capture), SYSTEM_RM=shutil.which("rm"),
                       PATH=str(tools) + os.pathsep + env["PATH"])

            def verify(args, wanted, ok):
                requests.clear()
                result = subprocess.run(["sh", SCRIPT, "--verify-only", "--token-stdin", "--panel", base, *args],
                                        input=TOKEN+"\n", env=env, capture_output=True, text=True, timeout=15)
                assert TOKEN not in result.stdout + result.stderr, "token printed"
                assert (result.returncode == 0) == ok, result.stdout + result.stderr
                assert requests == wanted, requests
                assert not list(stage.iterdir()), "left behind staged data"
                return result

            try:
                verify_mirror(base.removesuffix("/hidden"), root, env, bodies, requests, arch_agent)
                if args.release_dir:
                    verify_release(args.release_dir.resolve(strict=True), base.removesuffix("/hidden"),
                                   root, env, bodies, requests)
                # Same source bytes and independent compile-time digest as the
                # user-visible command; only the reviewed installer can run.
                # Its verify-only mode will not execute any downloaded package.
                bodies["install.sh"] = SCRIPT.read_bytes()
                template = COMMAND.read_text().replace("__BASE__", base).replace(
                    "__SHA256__", hashlib.sha256(SCRIPT.read_bytes()).hexdigest())
                join_env = dict(env, RELVO_INSTALL_VERIFY_ONLY="1")
                def join(expected, ok, listener=""):
                    requests.clear()
                    command = template.replace("{{TLS_LISTEN}}", listener)
                    assert "/dev/tty" in command and TOKEN not in command
                    for file in capture.iterdir():
                        file.unlink()
                    result = run_join(command, TOKEN, env=join_env)
                    assert (result.returncode == 0) == ok, result.stdout + result.stderr
                    assert requests == expected and not list(stage.iterdir()), requests
                    if ok:
                        final = tomllib.loads((capture / "agent.toml").read_text())
                        assert "agent_endpoints" not in final
                        assert final["identity"]["state_dir"] in ("/etc/relvo/relvo-agent", "/var/lib/relvo/relvo-agent")
                        assert final["enroll"]["base_url"] == base
                        assert final.get("tunnel_listens", []) == (
                            [{"scheme": "tls", "listen_addr": listener}] if listener else [])
                    else:
                        assert not list(capture.iterdir())

                names = ["install.sh", arch_agent+".sha256", arch_agent, "panel-ed25519.pub"]
                for listener in ("", "0.0.0.0:20001", "[::]:65535"):
                    join(names, True, listener)
                args = ["--component", "agent", "--enroll", "--tunnel-tls-listen"]
                for bad in ("", "0.0.0.0:0", "0.0.0.0:443", "0.0.0.0:02000", "0.0.0.0:32768",
                            "1.2.3.4:20001", "[::]:65536", "host:20001", "[::]:20001\n", "0.0.0.0:1:20001"):
                    verify([*args, bad], [], False)
                verify([*args, "[::]:21000", "--tunnel-tls-listen", "[::]:21001"], [], False)
                verify(["--component", "agent", "--tunnel-tls-listen", "[::]:21000"], [], False)
                bodies["install.sh"] = b"# harmless different build; must be rejected by its checksum\n"
                join(["install.sh"], False)
                verify(["--component", "agent", "--enroll"], [arch_agent+".sha256", arch_agent, "panel-ed25519.pub"], True)
                all_names = [n for x in ("relvo", "relvo-panel", "relvo-agent") for n in (x+".sha256", x)]
                verify(["--component", "all"], all_names, True)
                del bodies["relvo-agent.sha256"]
                verify(["--component", "all"], all_names[:-1], False)
                bodies["relvo-agent.sha256"] = b"00"*32
                verify(["--component", "agent"], ["relvo-agent.sha256", "relvo-agent"], False)
            finally:
                server.shutdown()
                thread.join()
    print("PASS: HTTPS mirror with manifest and archive only, authenticated panel, pinned join script, IPv4/IPv6 enrollment, service TOML and checksum failures. No installation.")


if __name__ == "__main__":
    main()
