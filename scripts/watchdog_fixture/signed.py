"""Build a local test-only publisher and encode the frozen UpgradeTask wire fields."""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def command(*argv, env=None, timeout=30):
    return subprocess.run(argv, env=env, timeout=timeout, check=True, stdout=subprocess.PIPE).stdout


def build(root):
    target = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    key = root / "temporary-ed25519"
    command("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
    public = command("openssl", "pkey", "-in", key, "-pubout", "-outform", "der")[-32:]
    env = dict(os.environ, RELVO_RELEASE_PUBKEY=public.hex())
    records = command("cargo", "build", "--message-format=json-render-diagnostics", "--locked", "--offline", "-p", "relvo-agent", "-p", "relvo-panel",
            env=env, timeout=1500)
    deps = {Path(file).parent for record in map(json.loads, records.splitlines())
            for file in record.get("filenames", []) if file.endswith((".rlib", ".so"))}
    debug = target / "debug"
    command("rustc", "--edition", "2024", Path(__file__).with_name("crash.rs"),
            *(f"-Ldependency={directory}" for directory in sorted(deps)), "--extern", f"relvo_agent={debug}/librelvo_agent.rlib",
            "-C", "strip=symbols", "-o", root / "crash", timeout=180)
    for file, strip in (("original", "--strip-debug"), ("healthy", "--strip-all")):
        command("strip", strip, "-o", root / file, debug / "relvo-agent")
    assert digest(root / "original") != digest(root / "healthy")
    return debug / "relvo-panel"


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def varint(n):
    data = bytearray()
    while n > 127:
        data.append(128 | (n & 127))
        n >>= 7
    data.append(n)
    return bytes(data)


def field(index, value):
    if isinstance(value, int):
        return varint(index << 3) + varint(value)
    return varint((index << 3) | 2) + varint(len(value)) + value


def signed_task(root, origin, task_id, case):
    binary = root / case
    version = b"99.0.0" if case == "crash" else command(binary, "--version").split()[1]
    now = int(time.time())
    fields = [task_id.encode(), version, f"{origin}/upgrade".encode(), digest(binary).encode(),
              b"", 0, now - 1, now + 300, b"linux", platform.machine().encode(), binary.stat().st_size]

    def sized(b):
        return len(b).to_bytes(4, "big") + b

    payload = (b"relvo-v1|upgrade|" + b"".join(map(sized, fields[:4])) + b"\0"
               + fields[6].to_bytes(8, "big") + fields[7].to_bytes(8, "big")
               + sized(fields[8]) + sized(fields[9]) + fields[10].to_bytes(8, "big"))
    (root / "payload").write_bytes(payload)
    signature = command("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", root / "temporary-ed25519",
                        "-in", root / "payload")
    fields[4] = base64.b64encode(signature)
    return b"".join(field(i, v) for i, v in enumerate(fields, 1)), version.decode()
