#!/usr/bin/env python3
"""Exercise packaging and offline installation checks without a release key.

Zig builds static fixtures by default. --build-musl uses real products and
--target-dir selects an existing two-architecture matrix.
"""

import argparse
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = runpy.run_path(str(ROOT / "scripts" / "test-release-preflight.py"))
TARGETS = FIXTURE["TARGETS"]
BINARIES = FIXTURE["BINARIES"]


def run(args, env, *, cwd=ROOT, failure=None, timeout=180):
    result = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=timeout)
    if "PRIVATE KEY" in result.stdout + result.stderr:
        raise RuntimeError("unexpected key material in subprocess output")
    if failure:
        if not result.returncode or failure not in result.stderr:
            raise RuntimeError("expected rejection did not occur: " + failure)
    elif result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed: {result.stderr[-2500:]} {result.stdout[-1000:]}")
    return result.stdout


def build(env, cwd, packages, triple=None):
    cmd = ["cargo", "zigbuild" if triple else "build", "--locked", "--offline", "--message-format=json"]
    if triple:
        cmd.extend(["--target", triple, "--features", "mimalloc"])
    for package, binary in packages.items():
        cmd.extend(["-p", package, "--bin", binary])
    products = {}
    for line in run(cmd, env, cwd=cwd, timeout=3600).splitlines():
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item.get("executable"):
            products[item["target"]["name"]] = Path(item["executable"])
    if set(products) != set(packages.values()):
        raise RuntimeError("Cargo did not report the expected binaries")
    return products


def build_matrix(root, env, products):
    target = root / "matrix"
    for arch, triple in TARGETS.items():
        path = target / triple / "release"
        path.mkdir(parents=True)
        if products:
            packages = {"relvo-cli": "relvo", "relvo-agent": "relvo-agent", "relvo-panel": "relvo-panel"}
            for name, exe in build(env, ROOT, packages, triple).items():
                shutil.copyfile(exe, path / name)
                (path / name).chmod(0o700)
        else:
            # Real ELF program tables and instructions, no libc or external inputs.
            source = root / "fixture.c"
            source.write_text("void _start(void) { __builtin_trap(); }\n")
            for name in BINARIES:
                run(["zig", "cc", "-target", triple.replace("-unknown", ""), "-nostdlib", "-static",
                     "-Os", source, "-o", path / name], env)
        print(f"Prepared {arch} static {'product' if products else 'fixture'} binaries", flush=True)
    return target


def archive_parser(description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--target-dir", type=Path, help="prebuilt ELF matrix for archive checks only")
    selection.add_argument("--build-musl", action="store_true", help="build both Linux musl product matrices in debug mode")
    return parser


def release_env():
    return {k: v for k, v in os.environ.items() if k not in (
        "RELVO_RELEASE_PUBKEY", "RELVO_UPGRADE_FIXTURE_DIR",
    )}


def check_archives(args):
    env = release_env()
    with tempfile.TemporaryDirectory(prefix="relvo-offline-test-") as temp:
        root = Path(temp)
        tool = [sys.executable, FIXTURE["TOOL"]]
        archive = root / "archives"
        ready = root / "release"
        targets = args.target_dir.resolve() if args.target_dir else build_matrix(root, env, args.build_musl)
        run([*tool, "package-all", "--target-dir", targets, "--out-dir", archive], env, timeout=600)
        run([*tool, "prepare", "--archives-dir", archive, "--out-dir", ready], env)
        run([*tool, "verify", "--release-dir", ready], env)
        for arch in TARGETS:
            FIXTURE["verify_installer"](ROOT / "deploy", ready, arch)
        print("PASS two unified archives, checksums and both offline installer architecture branches", flush=True)


if __name__ == "__main__":
    check_archives(archive_parser().parse_args())
