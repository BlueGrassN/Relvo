#!/usr/bin/env python3
"""Exercise packaging and offline installation checks without a release key.

Zig builds static fixtures by default. --build-musl uses real products and
--target-dir selects an existing two-architecture matrix. The optional
--check-managed-upgrade test separately exercises authenticated upgrade
instructions with temporary test keys, OpenSSL 3 and both source trees.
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
PRO = ROOT.parent / "Relvo-Pro"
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


def check_case(env, package, suite, test):
    output = run(["cargo", "test", "--locked", "--offline", "-p", package, "--test", suite,
                  "--", "--ignored", "--exact", test], env, timeout=1800)
    if "test result: ok. 1 passed;" not in output or test + " ... ok" not in output:
        raise RuntimeError("expected one passing integration case: " + test)
    print("PASS", test, flush=True)


def check_task(root, env, key, other):
    panel = build(env, PRO, {"relvo-panel-pro": "relvo-panel-pro"})["relvo-panel-pro"]
    agent = build(env, ROOT, {"relvo-agent": "relvo-agent"})["relvo-agent"]
    stage = root / "task"
    stage.mkdir()
    raw = stage / "relvo-agent"
    shutil.copyfile(agent, raw)
    version = run([agent, "--version"], env).split()[-1]
    cmd = [panel, "sign", "--file", raw, "--url", "https://panel.example:8443/hidden/download/agent",
           "--version", version, "--key-file"]
    # An unrelated runtime environment value must neither grant nor revoke trust.
    runtime = dict(env, RELVO_RELEASE_PUBKEY="00" * 32)
    run([*cmd, other], runtime, failure="does not match the pinned release key")
    if set(stage.iterdir()) != {raw}:
        raise RuntimeError("wrong signer left sidecars")
    run([*cmd, key], runtime)
    if (stage / "relvo-agent.sig").stat().st_size != 89:
        raise RuntimeError("invalid signature sidecar")
    tests = dict(env, RELVO_UPGRADE_FIXTURE_DIR=str(stage))
    check_case(tests, "relvo-panel-core", "hub_test", "upgrade::forwards_offline_release_fixture")
    check_case(tests, "relvo-agent", "updater_test", "release::accepts_offline_release_fixture")
    print("PASS offline CLI, authenticated Hub session and Agent verification of the actual Agent", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--target-dir", type=Path, help="prebuilt ELF matrix for archive checks only")
    selection.add_argument("--build-musl", action="store_true", help="build both Linux musl product matrices in debug mode")
    parser.add_argument("--check-managed-upgrade", action="store_true",
                        help="also test authorization of remote Agent upgrade tasks")
    args = parser.parse_args()
    env = {k: v for k, v in os.environ.items() if k not in (
        "RELVO_RELEASE_PUBKEY", "RELVO_UPGRADE_FIXTURE_DIR",
    )}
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
        print("PASS six archives, checksums and both offline installer architecture branches", flush=True)
        if args.check_managed_upgrade:
            key, other = root / "upgrade.pem", root / "other.pem"
            for sample in (key, other):
                run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", sample], env)
            public = subprocess.check_output(
                ["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], env=env, timeout=15)
            if len(public) != 44 or not public.startswith(bytes.fromhex("302a300506032b6570032100")):
                raise RuntimeError("expected an Ed25519 public key")
            check_task(root, dict(env, RELVO_RELEASE_PUBKEY=public[-32:].hex()), key, other)


if __name__ == "__main__":
    main()
