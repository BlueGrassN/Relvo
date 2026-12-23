#!/usr/bin/env python3
"""Local release contract tests with synthetic ELF fixtures."""

import gzip
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().with_name("release-preflight.py")
BINARIES = ("relvo", "relvo-agent", "relvo-panel")
ARCHES = {"amd64": 62, "arm64": 183}
TARGETS = {"amd64": "x86_64-unknown-linux-musl", "arm64": "aarch64-unknown-linux-musl"}
FIXTURE = "Synthetic packaging fixture; not a runnable program.\n"


def verify_installer(deploy, release, arch, failure=None):
    """Select each uname branch without executing a single staged ELF."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        stage = root / "stage"
        stage.mkdir()
        uname = root / "uname"
        machine = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
        uname.write_text(f'#!/bin/sh\n[ "$1" = -m ] || exit 2\necho {machine}\n')
        uname.chmod(0o700)
        env = {"PATH": f"{root}:{os.environ['PATH']}", "TMPDIR": str(stage), "LC_ALL": "C"}
        result = subprocess.run(
            ["sh", deploy / "install.sh", "--offline", release, "--component", "all", "--verify-only"],
            env=env, capture_output=True, stdin=subprocess.DEVNULL, text=True, timeout=120,
        )
        if list(stage.iterdir()):
            raise AssertionError("installer leaked staged artifacts")
        if failure:
            if result.returncode == 0 or failure not in result.stderr:
                raise AssertionError("installer did not reject the invalid release as expected")
            return
        if result.returncode or "no installation performed" not in result.stdout:
            raise AssertionError(result.stderr or "installer did not complete verification")
        for binary in ("relvo",):
            if f"verified {binary}-linux-{arch}.tar.gz against SHA256SUMS.txt" not in result.stdout:
                raise AssertionError(f"missing installer digest check for {binary}/{arch}")


def fixture_elf(machine, segment=1):
    # Enough *metadata* to test packaging across both machine types, with
    # neither executable instructions nor any invocation of these files.
    e_ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    header = struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack("<IIQQQQQQ", segment, 0, 0, 0, 0, 0, 0, 0)
    return e_ident + header + ph + FIXTURE.encode("ascii")


class ReleasePreflight(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.case = Path(self.temp.name)
        self.deploy = TOOL.parent.parent / "deploy"
        self.source = self.case / "archives"
        self.source.mkdir()
        self.ready = self.case / "verified"

    def run_tool(self, *args, error=None, build_env=None):
        # The preflight must run with only the Python standard library.
        reply = subprocess.run(
            [sys.executable, "-I", "-B", TOOL, *args],
            env={"PATH": "", "LC_ALL": "C", **(build_env or {})}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=20,
        )
        if error is None:
            self.assertEqual(reply.returncode, 0, reply.stderr)
        else:
            self.assertNotEqual(reply.returncode, 0, reply.stdout)
            self.assertIn(error, reply.stderr)
        return reply.stdout

    def stage_archives(self, pins=None):
        for arch, machine in ARCHES.items():
            binary_dir = self.case / arch
            binary_dir.mkdir()
            for file in BINARIES:
                path = binary_dir / file
                path.write_bytes(fixture_elf(machine) + (pins or {}).get((arch, file), b""))
                path.chmod(0o755)
            packages = self.case / (arch + "-packed")
            self.run_tool("package", "--arch", arch, "--bin-dir", binary_dir, "--out-dir", packages)
            self.assertEqual(
                {p.name for p in packages.iterdir()},
                {f"{name}-linux-{arch}.tar.gz" for name in BINARIES},
            )
            for path in packages.iterdir():
                shutil.copyfile(path, self.source / path.name)

    def prepare(self, *, error=None):
        self.run_tool("prepare", "--archives-dir", self.source, "--out-dir", self.ready, error=error)

    def verify(self, *, error=None):
        self.run_tool("verify", "--release-dir", self.ready, error=error)

    def test_release_record_binds_checkout_manifest_and_public_fingerprint(self):
        key = "b7" * 32
        env = {"RELEASE_REVISION": "a" * 40, "RELVO_RELEASE_PUBKEY": key}
        self.stage_archives({(arch, name): key.encode() for arch in ARCHES for name in BINARIES})
        self.prepare()
        report = self.case / "summary.md"
        args = ("verify", "--release-dir", self.ready, "--record", report)
        self.run_tool(*args, error="full release commit")
        self.run_tool(*args, build_env={**env, "RELVO_RELEASE_PUBKEY": "00" * 32},
                      error="verification key missing")
        self.assertFalse(report.exists())
        self.run_tool(*args, build_env=env)
        text = report.read_text()
        self.assertIn(env["RELEASE_REVISION"], text)
        self.assertIn(hashlib.sha256(bytes.fromhex(key)).hexdigest(), text)
        self.assertIn((self.ready / "SHA256SUMS.txt").read_text(), text)
        self.assertNotIn(key, text)
        self.verify()

    def test_bundled_agent_pin_cannot_stand_in_for_missing_panel_pin(self):
        key = "b7" * 32
        self.stage_archives({(arch, "relvo-agent"): key.encode() for arch in ARCHES})
        self.prepare()
        self.run_tool("verify", "--release-dir", self.ready, "--record", self.case / "summary.md",
                      build_env={"RELEASE_REVISION": "c" * 64, "RELVO_RELEASE_PUBKEY": key},
                      error="verification key missing")

    def canonical_manifest(self):
        return "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(self.ready.glob("*.tar.gz"))
        ).encode("ascii")

    def cargo_target(self):
        target = self.case / "cargo-target"
        for arch, triple in TARGETS.items():
            directory = target / triple / "release"
            directory.mkdir(parents=True)
            for name in BINARIES:
                path = directory / name
                path.write_bytes(fixture_elf(ARCHES[arch]) + name.encode("ascii"))
                path.chmod(0o700)
        return target

    def package_all(self, target, out, error=None):
        self.run_tool("package-all", "--target-dir", target, "--out-dir", out, error=error)

    def test_package_all_matches_single_archives_and_preserves_payloads(self):
        target = self.cargo_target()
        original = {p: p.read_bytes() for p in target.glob("*/release/*")}
        self.package_all(target, self.ready)
        self.assertEqual(
            {p.name for p in self.ready.iterdir()},
            {f"{name}-linux-{arch}.tar.gz" for arch in ARCHES for name in BINARIES},
        )
        for arch, triple in TARGETS.items():
            bin_dir = target / triple / "release"
            single = self.case / arch
            args = ("package", "--arch", arch, "--bin-dir", bin_dir, "--out-dir", single)
            self.run_tool(*args)
            self.run_tool(*args, error="already exists")
            for name in BINARIES:
                with self.subTest(arch=arch, binary=name):
                    path = self.ready / f"{name}-linux-{arch}.tar.gz"
                    self.assertFalse(path.is_symlink())
                    self.assertEqual(path.read_bytes(), (single / path.name).read_bytes())
                    with gzip.open(path, "rb") as stream:
                        self.assertEqual(stream.read(tarfile.BLOCKSIZE)[257:265], tarfile.POSIX_MAGIC)
                    with tarfile.open(path, "r:gz") as archive:
                        self.assertEqual(archive.getnames(), [name])
                        member = archive.getmember(name)
                        self.assertTrue(member.isreg())
                        self.assertEqual(member.mode, 0o755)
                        with archive.extractfile(member) as payload:
                            self.assertEqual(payload.read(), original[bin_dir / name])

    def test_package_all_bad_last_input_leaves_no_output_or_staging(self):
        target = self.cargo_target()
        last = target / TARGETS["arm64"] / "release" / "relvo-panel"
        before = set(self.case.iterdir())
        last.unlink()
        self.package_all(target, self.ready, error="missing required file: relvo-panel")
        self.assertEqual(set(self.case.iterdir()), before)
        last.write_bytes(fixture_elf(ARCHES["amd64"]))
        last.chmod(0o755)
        self.package_all(target, self.ready, error="not a native executable for arm64")
        self.assertEqual(set(self.case.iterdir()), before)
        last.unlink()
        last.symlink_to(last.with_name("relvo"))
        self.package_all(target, self.ready, error="must be a regular nonempty file")
        self.assertEqual(set(self.case.iterdir()), before)

    def test_package_all_rejects_existing_outputs_including_symlinks(self):
        target = self.cargo_target()
        file = self.case / "file"
        file.write_text(FIXTURE)
        empty = self.case / "empty"
        empty.mkdir()
        sentinel = self.source / "keep"
        sentinel.write_text(FIXTURE)
        link = self.case / "linked"
        link.symlink_to(empty)
        dangling = self.case / "dangling"
        dangling.symlink_to(self.ready)
        before = set(self.case.iterdir())
        for out in (file, empty, self.source, link, dangling):
            with self.subTest(output=out.name):
                inode = out.lstat().st_ino
                self.package_all(target, out, error="already exists")
                self.assertEqual(out.lstat().st_ino, inode)
                self.assertEqual(set(self.case.iterdir()), before)
        self.assertEqual(file.read_text(), FIXTURE)
        self.assertEqual(list(empty.iterdir()), [])
        self.assertEqual(list(self.source.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_text(), FIXTURE)
        self.assertEqual(link.readlink(), empty)
        self.assertEqual(dangling.readlink(), self.ready)

    def test_package_all_requires_existing_parent(self):
        target = self.cargo_target()
        before = set(self.case.iterdir())
        self.package_all(target, self.ready / "archives", error="could not read or stage")
        self.assertEqual(set(self.case.iterdir()), before)

    def collect_inputs(self):
        target = self.cargo_target()
        for arch, triple in TARGETS.items():
            self.run_tool("package", "--arch", arch, "--bin-dir", target / triple / "release",
                          "--out-dir", self.case / arch)
        return self.case / "amd64", self.case / "arm64"

    def collect(self, amd64, arm64, *, out=None, error=None):
        self.run_tool("collect", "--amd64-dir", amd64, "--arm64-dir", arm64,
                      "--out-dir", self.ready if out is None else out, error=error)

    def test_collect_preserves_all_six_archive_streams(self):
        amd64, arm64 = self.collect_inputs()
        changed = amd64 / "relvo-agent-linux-amd64.tar.gz"
        # A different gzip timestamp makes rebuilding with package distinguishable from copying.
        original = changed.read_bytes()
        changed.write_bytes(gzip.compress(gzip.decompress(original), mtime=1))
        self.assertNotEqual(changed.read_bytes(), original)
        inputs = {path: path.read_bytes() for directory in (amd64, arm64) for path in directory.iterdir()}
        self.collect(amd64, arm64)
        self.assertEqual({path.name: path.read_bytes() for path in self.ready.iterdir()},
                         {path.name: data for path, data in inputs.items()})
        self.assertEqual({path: path.read_bytes() for directory in (amd64, arm64) for path in directory.iterdir()},
                         inputs)

    def test_collect_bad_last_input_leaves_no_output_or_staging(self):
        amd64, arm64 = self.collect_inputs()
        last = arm64 / "relvo-panel-linux-arm64.tar.gz"
        before = set(self.case.iterdir())
        last.unlink()
        self.collect(amd64, arm64, error="missing release files: relvo-panel-linux-arm64.tar.gz")
        self.assertEqual(set(self.case.iterdir()), before)
        self.assertFalse(last.exists())
        for data, error in (
            ((amd64 / "relvo-panel-linux-amd64.tar.gz").read_bytes(), "not a native executable for arm64"),
            ((arm64 / "relvo-agent-linux-arm64.tar.gz").read_bytes(), "must contain a single regular relvo-panel"),
            (b"not a gzip stream", "cannot validate release archive"),
        ):
            with self.subTest(error=error):
                last.write_bytes(data)
                self.collect(amd64, arm64, error=error)
                self.assertEqual(set(self.case.iterdir()), before)
                self.assertEqual(last.read_bytes(), data)

    def test_collect_rejects_extras_and_direct_input_symlinks(self):
        amd64, arm64 = self.collect_inputs()
        before = set(self.case.iterdir())
        extra = arm64 / "notes.txt"
        extra.write_text(FIXTURE)
        self.collect(amd64, arm64, error="unexpected files")
        self.assertEqual(extra.read_text(), FIXTURE)
        self.assertEqual(set(self.case.iterdir()), before)
        extra.unlink()

        link = self.case / "linked"
        link.symlink_to(arm64, target_is_directory=True)
        self.collect(amd64, link, error="arm64 input must be an existing directory, not a symlink")
        last = arm64 / "relvo-panel-linux-arm64.tar.gz"
        saved = self.case / "saved"
        last.rename(saved)
        last.symlink_to(saved)
        self.collect(amd64, arm64, error="must be a regular nonempty file")
        self.assertEqual(last.readlink(), saved)
        self.assertEqual(set(self.case.iterdir()), before | {link, saved})

    def test_collect_preserves_existing_outputs_and_rejects_overlaps(self):
        amd64, arm64 = self.collect_inputs()
        existing = self.source / "keep"
        existing.write_text(FIXTURE)
        empty = self.case / "empty"
        empty.mkdir()
        link = self.case / "linked"
        link.symlink_to(amd64, target_is_directory=True)
        dangling = self.case / "dangling"
        dangling.symlink_to(self.ready)
        before = set(self.case.iterdir())
        for out in (existing, empty, self.source, link, dangling):
            with self.subTest(out=out):
                inode = out.lstat().st_ino
                self.collect(amd64, arm64, out=out, error="already exists")
                self.assertEqual(out.lstat().st_ino, inode)
        self.assertEqual(existing.read_text(), FIXTURE)
        for a, b, out in ((amd64, amd64, self.ready), (self.case, arm64, self.ready),
                          (amd64, arm64, amd64), (amd64, arm64, link / "new")):
            with self.subTest(a=a, b=b, out=out):
                self.collect(a, b, out=out, error="must not overlap")
        self.collect(amd64, arm64, out=self.ready / "new", error="output parent must be an existing directory")
        self.assertFalse((amd64 / "new").exists())
        self.assertEqual(list(empty.iterdir()), [])
        self.assertEqual(set(self.case.iterdir()), before)

    def test_prepare_creates_exactly_two_archives_and_canonical_manifest(self):
        self.stage_archives()
        before = {p.name: p.read_bytes() for p in self.source.iterdir()}
        self.prepare()
        self.verify()
        self.assertEqual({p.name for p in self.ready.iterdir()}, {"relvo-linux-amd64.tar.gz", "relvo-linux-arm64.tar.gz", "SHA256SUMS.txt"})
        self.assertEqual((self.ready / "SHA256SUMS.txt").read_bytes(), self.canonical_manifest())
        self.assertEqual({p.name: p.read_bytes() for p in self.source.iterdir()}, before)
        self.prepare(error="already exists")

    def test_offline_installer_verifies_both_architectures_and_rejects_tampering(self):
        archives = self.case / "packages"
        self.package_all(self.cargo_target(), archives)
        self.run_tool("prepare", "--archives-dir", archives, "--out-dir", self.ready)
        self.verify()
        for arch in ARCHES:
            verify_installer(self.deploy, self.ready, arch)
        manifest = self.ready / "SHA256SUMS.txt"
        original = manifest.read_bytes()
        digest = hashlib.sha256((self.ready / "relvo-linux-amd64.tar.gz").read_bytes()).hexdigest()
        manifest.write_bytes(original.replace(digest.encode("ascii"), b"0" * 64))
        verify_installer(self.deploy, self.ready, "amd64", "sha256 mismatch")
        manifest.write_bytes(original)
        archive = self.ready / "relvo-linux-arm64.tar.gz"
        archive.write_bytes(archive.read_bytes() + b"changed")
        verify_installer(self.deploy, self.ready, "arm64", "sha256 mismatch")

    def test_panel_only_stages_both_agent_architectures_and_sidecars(self):
        packages = self.case / "packages"
        target = self.cargo_target()
        self.package_all(target, packages)
        self.run_tool("prepare", "--archives-dir", packages, "--out-dir", self.ready)
        expected = {}
        for arch, triple in TARGETS.items():
            data = (target / triple / "release" / "relvo-agent").read_bytes()
            name = f"relvo-agent-linux-{arch}"
            expected[name] = data
            expected[name + ".sha256"] = (hashlib.sha256(data).hexdigest() + "\n").encode()
        for arch in ARCHES:
            extracted = self.case / arch
            extracted.mkdir()
            with tarfile.open(self.ready / f"relvo-linux-{arch}.tar.gz", "r:gz") as tar:
                self.assertEqual(tar.getnames(), ["relvo"])
                tar.extractall(extracted, filter="data")
            # Exercise the actual shell extraction and cache publisher. Do
            # not execute synthetic or foreign-architecture binaries.
            source = (self.deploy / "install.sh").read_text()
            digest = source[source.index("lower() {"):source.index("manifest_digest() {")]
            unpack = source[source.index("verify_native_header() {"):source.index("install_binary() {")]
            state = extracted / "state"
            cache = state / "relvo-panel/pkg-cache"
            cache.mkdir(parents=True, exist_ok=True)
            (cache / "relvo-agent-linux-amd64").write_bytes(b"old")
            script = 'set -eu\ninit=procd\nstate_root=$1\nworkdir=$2\narch=$3\nlog() { :; }\ndie() { echo "$*" >&2; exit 1; }\n'
            subprocess.run(["sh", "-c", script + digest + unpack + '\nextract_unified_agents "$workdir/relvo"\ndeploy_panel_cache', "test", state, extracted, arch], check=True, timeout=10)
            self.assertEqual({p.name: p.read_bytes() for p in cache.iterdir()}, expected)
            verify_installer(self.deploy, self.ready, arch)
        subprocess.run(["sh", self.deploy / "install.sh", "--offline", self.ready,
                        "--component", "panel", "--verify-only"], check=True, timeout=20, capture_output=True)

    def test_prepare_rejects_bad_inputs_without_leaving_staged_files(self):
        self.stage_archives()
        before = set(self.case.iterdir())
        archive = self.source / "relvo-agent-linux-arm64.tar.gz"
        data = archive.read_bytes()
        archive.unlink()
        self.prepare(error="missing release files")
        archive.write_bytes(b"not a valid archive")
        self.prepare(error="cannot validate release archive")
        archive.write_bytes(data)
        (self.source / "notes.txt").write_text(FIXTURE)
        self.prepare(error="unexpected files")
        self.assertEqual(set(self.case.iterdir()), before)

    def test_verify_requires_exact_regular_release_files(self):
        self.stage_archives()
        self.prepare()
        extra = self.ready / "notes.txt"
        extra.write_text(FIXTURE)
        self.verify(error="unexpected files")
        extra.unlink()
        for name in ("SHA256SUMS.txt", "relvo-linux-amd64.tar.gz"):
            with self.subTest(name=name):
                path = self.ready / name
                saved = self.case / name
                path.rename(saved)
                self.verify(error="missing release files")
                path.symlink_to(saved)
                self.verify(error="must be a regular nonempty file")
                path.unlink()
                saved.rename(path)

    def test_verify_requires_canonical_manifest_and_matching_packages(self):
        self.stage_archives()
        self.prepare()
        manifest = self.ready / "SHA256SUMS.txt"
        original = manifest.read_bytes()
        lines = original.splitlines(keepends=True)
        for size in (0, 8193):
            manifest.write_bytes(b"x" * size)
            self.verify(error="must be a regular nonempty file")
        for invalid in (original + b"\n", original[:-1], original + lines[0],
                        b"".join(lines[1:]), b"".join(reversed(lines)), original.replace(b"  ", b" ")):
            with self.subTest(invalid=invalid):
                manifest.write_bytes(invalid)
                self.verify(error="manifest does not match")
        manifest.write_bytes(original)
        # Repack a valid replacement carrier with an altered host and the
        # same exact Agent set but retain the old manifest.
        bin_dir = self.case / "amd64"
        p = bin_dir / "relvo"
        p.write_bytes(p.read_bytes() + b"new local candidate\n")
        replacement = self.case / "repacked"
        self.run_tool("package", "--arch", "amd64", "--bin-dir", bin_dir, "--out-dir", replacement)
        name = "relvo-linux-amd64.tar.gz"
        shutil.copyfile(replacement / name, self.source / name)
        new = self.case / "new-release"
        self.run_tool("prepare", "--archives-dir", self.source, "--out-dir", new)
        shutil.copyfile(new / name, self.ready / name)
        self.verify(error="manifest does not match")

    @staticmethod
    def carrier_offsets(raw):
        member = tarfile.TarInfo.frombuf(raw[:512], "utf-8", "strict")
        end = 512 + member.size
        magic, amd, arm, _, _ = struct.unpack("<8sQQ32s32s", raw[end - 88:end])
        assert magic == b"RVPKG02\0"
        return end - 88 - amd - arm, end - 88 - arm, end - 88, end

    def test_verify_checks_embedded_agents_even_when_archive_checksums_match(self):
        self.stage_archives()
        self.prepare()
        for host_arch in ARCHES:
            carrier = self.ready / f"relvo-linux-{host_arch}.tar.gz"
            original = carrier.read_bytes()
            raw = gzip.decompress(original)
            amd, arm, footer, _ = self.carrier_offsets(raw)
            for arch, offset, digest_offset in (("amd64", amd, footer+24), ("arm64", arm, footer+56)):
                for pos in (offset + 120, digest_offset):
                    with self.subTest(host=host_arch, agent=arch, offset=pos):
                        modified = bytearray(raw)
                        modified[pos] ^= 1
                        carrier.write_bytes(gzip.compress(modified, mtime=0))
                        (self.ready / "SHA256SUMS.txt").write_bytes(self.canonical_manifest())
                        self.verify(error=f"invalid bundled Agent digest for {arch}")
                        verify_installer(self.deploy, self.ready, host_arch, "sha256 mismatch")
            carrier.write_bytes(original)
            (self.ready / "SHA256SUMS.txt").write_bytes(self.canonical_manifest())

    def test_unified_footer_lengths_and_architectures_fail_closed(self):
        self.stage_archives()
        self.prepare()
        carrier = self.ready / "relvo-linux-amd64.tar.gz"
        original = gzip.decompress(carrier.read_bytes())
        amd, arm, footer, _ = self.carrier_offsets(original)
        for defect, preflight_error, installer_error in (
            ("magic", "invalid embedded Agent footer", "invalid embedded Agent footer"),
            ("length", "invalid embedded Agent footer", "invalid embedded Agent footer"),
            ("architecture", "not a native executable for amd64", "architecture mismatch"),
        ):
            raw = bytearray(original)
            if defect == "magic":
                raw[footer] ^= 1
            elif defect == "length":
                raw[footer+8:footer+16] = struct.pack("<Q", 2**64-1)
            else:
                raw[amd+18] = ARCHES["arm64"]
                raw[footer+24:footer+56] = hashlib.sha256(raw[amd:arm]).digest()
            carrier.write_bytes(gzip.compress(raw, mtime=0))
            (self.ready / "SHA256SUMS.txt").write_bytes(self.canonical_manifest())
            self.verify(error=preflight_error)
            verify_installer(self.deploy, self.ready, "amd64", installer_error)

    def test_verify_rejects_inconsistent_agent_sets_with_valid_digests(self):
        self.stage_archives()
        self.prepare()
        carrier = self.ready / "relvo-linux-arm64.tar.gz"
        raw = bytearray(gzip.decompress(carrier.read_bytes()))
        _, arm, footer, _ = self.carrier_offsets(raw)
        raw[arm + 120] ^= 1
        raw[footer+56:footer+88] = hashlib.sha256(raw[arm:footer]).digest()
        carrier.write_bytes(gzip.compress(raw, mtime=0))
        (self.ready / "SHA256SUMS.txt").write_bytes(self.canonical_manifest())
        self.verify(error="embedded Agent sets do not match")

    def test_verify_checks_architecture_and_layout_even_when_archive_checksums_match(self):
        self.stage_archives()
        self.prepare()
        archive = self.ready / "relvo-linux-arm64.tar.gz"
        raw = gzip.decompress(archive.read_bytes())
        end = self.carrier_offsets(raw)[-1]
        padded = (end + 511) // 512 * 512
        for data, error in (
            ((self.ready / "relvo-linux-amd64.tar.gz").read_bytes(), "not a native executable for arm64"),
            (gzip.compress(raw[:end] + b"x" + raw[end + 1:]), "invalid archive payload padding"),
            (gzip.compress(raw[:padded] + raw), "extra archive entries or invalid padding"),
            (archive.read_bytes()[:-3], "cannot validate release archive"),
        ):
            with self.subTest(error=error):
                archive.write_bytes(data)
                (self.ready / "SHA256SUMS.txt").write_bytes(self.canonical_manifest())
                self.verify(error=error)

    def test_non_native_or_dynamic_binary_never_leaves_a_package(self):
        incoming = self.case / "incoming"
        incoming.mkdir()
        for name in BINARIES:
            p = incoming / name
            p.write_bytes(fixture_elf(ARCHES["arm64"]))
            p.chmod(0o755)
        args = ("package", "--arch", "amd64", "--bin-dir", incoming, "--out-dir", self.ready)
        self.run_tool(*args, error="not a native executable for amd64")
        self.assertFalse(self.ready.exists())
        for name in BINARIES:
            (incoming / name).write_bytes(fixture_elf(ARCHES["amd64"], segment=3))
        self.run_tool(*args, error="needs a dynamic loader")
        self.assertFalse(self.ready.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
