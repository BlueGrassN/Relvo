#!/usr/bin/env python3
"""Local, fail-closed Community release packaging; does not publish anything."""

import argparse
import contextlib
import gzip
import hashlib
import io
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
import zlib
import tempfile
from pathlib import Path

BINARIES = ("relvo", "relvo-agent", "relvo-panel")
MACHINE = {"amd64": 62, "arm64": 183}
MUSL_TARGETS = {
    "amd64": "x86_64-unknown-linux-musl",
    "arm64": "aarch64-unknown-linux-musl",
}
ARCHIVES = {
    f"{binary}-linux-{arch}.tar.gz": (binary, arch)
    for arch in MACHINE
    for binary in BINARIES
}
MANIFEST = "SHA256SUMS.txt"
MAX_BINARY = 256 * 1024 * 1024
MAX_ARCHIVE = MAX_BINARY


class ReleaseError(Exception):
    """A release failed a local packaging or integrity check."""


def regular(path, cap):
    try:
        meta = path.lstat()
    except FileNotFoundError:
        raise ReleaseError(f"missing required file: {path.name}") from None
    if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= cap:
        raise ReleaseError(f"{path.name} must be a regular nonempty file of at most {cap} bytes")
    return meta


def validate_native(file, size, arch, name, start=0):
    """Inspect ELF64 metadata only; never execute a built or downloaded file."""
    header = file.read(64)
    if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
        raise ReleaseError(f"{name} is not a 64-bit little-endian Linux ELF")
    kind, machine, version = struct.unpack_from("<HHI", header, 16)
    offset, = struct.unpack_from("<Q", header, 32)
    eh_size, ph_size, ph_count = struct.unpack_from("<HHH", header, 52)
    if kind not in (2, 3) or machine != MACHINE[arch] or version != 1:
        raise ReleaseError(f"{name} is not a native executable for {arch}")
    if (eh_size != 64 or ph_size != 56 or not 0 < ph_count <= 256 or not 64 <= offset <= 1024 * 1024
            or offset + ph_size * ph_count > size):
        raise ReleaseError(f"{name} has an invalid ELF program table")
    file.seek(start + offset)
    loadable = False
    for _ in range(ph_count):
        ph = file.read(ph_size)
        if len(ph) != ph_size:
            raise ReleaseError(f"{name} has a truncated ELF program table")
        segment, = struct.unpack_from("<I", ph)
        if segment == 3:  # PT_INTERP implies an OS-supplied dynamic loader.
            raise ReleaseError(f"{name} needs a dynamic loader; release artifacts must be native static ELFs")
        loadable |= segment == 1  # PT_LOAD
    if not loadable:
        raise ReleaseError(f"{name} has no loadable ELF segment")


@contextlib.contextmanager
def new_directory(out):
    if out.exists() or out.is_symlink():
        raise ReleaseError("output directory already exists; choose a fresh staging path")
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".relvo-release-") as temp:
        build = Path(temp) / "out"
        build.mkdir()
        yield build
        # The caller validated everything before making files visible to an uploader.
        build.rename(out)


def write_archives(arch, bin_dir, stage):
    for name in BINARIES:
        path = bin_dir / name
        meta = regular(path, MAX_BINARY)
        if not meta.st_mode & 0o111:
            raise ReleaseError(f"{name} must be executable")
        with path.open("rb") as binary:
            validate_native(binary, meta.st_size, arch, name)
            binary.seek(0)
            archive = f"{name}-linux-{arch}.tar.gz"
            with (stage / archive).open("xb") as raw:
                with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as gz:
                    with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                        member = tarfile.TarInfo(name)
                        member.size, member.mode = meta.st_size, 0o755
                        tar.addfile(member, binary)
            verify_archive(stage / archive, name, arch)


def package(arch, bin_dir, out):
    with new_directory(out) as stage:
        write_archives(arch, bin_dir, stage)


def package_all(target_dir, out):
    with new_directory(out) as stage:
        for arch, triple in MUSL_TARGETS.items():
            write_archives(arch, target_dir / triple / "release", stage)
        require_exact(stage, set(ARCHIVES))


def collect(amd64_dir, arm64_dir, out):
    inputs = {"amd64": amd64_dir, "arm64": arm64_dir}
    for arch, directory in inputs.items():
        if directory.is_symlink() or not directory.is_dir():
            raise ReleaseError(f"{arch} input must be an existing directory, not a symlink")
    if not out.parent.is_dir():
        raise ReleaseError("output parent must be an existing directory")

    # Resolve any ancestor aliases without following the output leaf.
    paths = [directory.resolve() for directory in inputs.values()]
    paths.append(out.parent.resolve() / out.name)
    for i, path in enumerate(paths):
        if any(path.is_relative_to(other) or other.is_relative_to(path) for other in paths[:i]):
            raise ReleaseError("input and output directories must not overlap")
    for arch, directory in inputs.items():
        require_exact(directory, {name for name, (_, target) in ARCHIVES.items() if target == arch})

    with new_directory(out) as stage:
        for archive, (binary, arch) in ARCHIVES.items():
            source = inputs[arch] / archive
            regular(source, MAX_ARCHIVE)
            staged = stage / archive
            shutil.copyfile(source, staged)
            verify_archive(staged, binary, arch)


def verify_archive(path, binary, arch, *, agents=None, pin=None):
    """Validate the exact USTAR layout and return the first executable's SHA-256.

    Jobs compile the two architectures independently. Only the final panel
    archives include the cache, bound to both standalone Agent digests.
    """
    regular(path, MAX_ARCHIVE)
    try:
        with gzip.open(path, "rb") as f:
            header = f.read(tarfile.BLOCKSIZE)
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            if (header[257:265] != tarfile.POSIX_MAGIC or member.name != binary
                    or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or not member.mode & 0o111 or not 0 < member.size <= MAX_BINARY):
                raise ReleaseError(f"{path.name} must contain a single regular {binary} binary")
            validate_native(f, member.size, arch, path.name, tarfile.BLOCKSIZE)

            f.seek(tarfile.BLOCKSIZE)
            digest = payload_digest(f, member.size, pin=pin)
            for target, expected in (agents or {}).items():
                name = f"packages/relvo-agent-linux-{target}"
                raw = f.read(tarfile.BLOCKSIZE)
                item = tarfile.TarInfo.frombuf(raw, "utf-8", "strict")
                if (not 0 < item.size <= MAX_BINARY or
                        raw != cache_header(name, item.size).tobuf(tarfile.USTAR_FORMAT)
                        or payload_digest(f, item.size) != expected):
                    raise ReleaseError(f"invalid bundled Agent for {target}")
                sidecar = (expected + "\n").encode("ascii")
                if (f.read(512) != cache_header(name + ".sha256", len(sidecar)).tobuf(tarfile.USTAR_FORMAT)
                        or f.read(512) != sidecar.ljust(512, b"\0")):
                    raise ReleaseError(f"invalid bundled Agent digest for {target}")
            tail = f.read(2 * tarfile.RECORDSIZE + 1)
            if (len(tail) < 2 * tarfile.BLOCKSIZE or any(tail)
                    or len(tail) > 2 * tarfile.RECORDSIZE
                    or len(tail) % tarfile.BLOCKSIZE != 0):
                raise ReleaseError(f"{path.name} has extra archive entries or invalid padding")
            return digest
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error):
        raise ReleaseError(f"cannot validate release archive {path.name}") from None


def payload_digest(stream, size, *, pin=None):
    digest = hashlib.sha256()
    overlap = b""
    remaining = size
    while remaining:
        chunk = stream.read(min(remaining, 128 * 1024))
        if not chunk:
            raise ReleaseError("truncated archive payload")
        remaining -= len(chunk)
        digest.update(chunk)
        if pin:
            if pin in overlap + chunk:
                pin = None
            else:
                overlap = chunk[1 - len(pin):]
    if pin:
        raise ReleaseError("release verification key missing from the primary executable")
    pad = -size % tarfile.BLOCKSIZE
    if stream.read(pad) != bytes(pad):
        raise ReleaseError("invalid archive payload padding")
    return digest.hexdigest()


def cache_header(name, size):
    info = tarfile.TarInfo(name)
    info.size, info.mode = size, 0o644
    return info


def bundle_panels(stage):
    # First validate the complete per-architecture input set. Only stream
    # validated, fixed-name members from the private staging
    # directory. No execution or extraction of archive paths.
    digests = {name: verify_archive(stage / name, binary, arch)
               for name, (binary, arch) in ARCHIVES.items()}
    for arch in MACHINE:
        panel = stage / f"relvo-panel-linux-{arch}.tar.gz"
        output = panel.with_suffix(".bundled")
        with output.open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as gz, \
                tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            with gzip.open(panel, "rb") as src:
                tar.addfile(tarfile.TarInfo.frombuf(src.read(512), "utf-8", "strict"), src)
            for target in MACHINE:
                name = f"relvo-agent-linux-{target}"
                archive = name + ".tar.gz"
                with gzip.open(stage / archive, "rb") as src:
                    member = tarfile.TarInfo.frombuf(src.read(512), "utf-8", "strict")
                    tar.addfile(cache_header("packages/" + name, member.size), src)
                sidecar = (digests[archive] + "\n").encode("ascii")
                tar.addfile(cache_header(f"packages/{name}.sha256", len(sidecar)), io.BytesIO(sidecar))
        output.replace(panel)


def require_exact(directory, wanted):
    actual = {p.name for p in directory.iterdir()}
    missing = sorted(wanted - actual)
    if missing:
        raise ReleaseError(f"missing release files: {', '.join(missing)}")
    if actual != wanted:
        raise ReleaseError("unexpected files in release input; use a clean artifacts directory")


def expected_manifest(archive_dir, *, inspect, pin=None):
    lines = []
    agents = {arch: verify_archive(archive_dir / f"relvo-agent-linux-{arch}.tar.gz", "relvo-agent", arch, pin=pin)
              for arch in MACHINE} if inspect else {}
    for archive, (binary, arch) in sorted(ARCHIVES.items()):
        path = archive_dir / archive
        if inspect:
            if binary == "relvo-panel":
                verify_archive(path, binary, arch, agents=agents, pin=pin)
            elif binary != "relvo-agent":
                verify_archive(path, binary, arch)
        else:
            regular(path, MAX_ARCHIVE)
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        lines.append(f"{digest}  {archive}\n")
    return "".join(lines).encode("ascii")


def verify(release, *, pin=None):
    require_exact(release, {*ARCHIVES, MANIFEST})
    regular(release / MANIFEST, 8192)
    if (release / MANIFEST).read_bytes() != expected_manifest(release, inspect=True, pin=pin):
        raise ReleaseError("manifest does not match the exact six release archives")


def verify_release_record(release, output):
    revision = os.environ.get("RELEASE_REVISION", "")
    key = os.environ.get("RELVO_RELEASE_PUBKEY", "")
    if not re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", revision):
        raise ReleaseError("expected the full release commit ID")
    if not re.fullmatch("[a-f0-9]{64}", key):
        raise ReleaseError("expected a lowercase hex release verification key")
    if output.resolve().is_relative_to(release.resolve()):
        raise ReleaseError("write the release record outside the verified archives")
    verify(release, pin=key.encode("ascii"))
    root = Path(__file__).resolve().parents[1]
    fingerprint = hashlib.sha256(bytes.fromhex(key)).hexdigest()
    lines = ["## Release verification", "", "Source commit `" + revision + "`", "",
             "SHA-256 of the raw Ed25519 upgrade verification key", "",
             "`" + fingerprint + "`", "", "### SHA-256 digests", "", "```"]
    for file in ("Cargo.lock", "web/package-lock.json", "deploy/install.sh", MANIFEST):
        path = (release if file == MANIFEST else root) / file
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {file}")
    lines.extend([(release / MANIFEST).read_text().strip(), "```", ""])
    with output.open("x", encoding="utf-8") as record:
        record.write("\n".join(lines))


def prepare(source, out):
    require_exact(source, set(ARCHIVES))
    with new_directory(out) as stage:
        for archive in ARCHIVES:
            regular(source / archive, MAX_ARCHIVE)
            shutil.copyfile(source / archive, stage / archive)
        bundle_panels(stage)
        (stage / MANIFEST).write_bytes(expected_manifest(stage, inspect=False))
        # Repeat the standalone check, including both embedded Agent copies,
        # before publishing the directory under its final name.
        verify(stage)


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    pack = commands.add_parser("package", help="stage the three architecture-specific raw executables in tarballs")
    pack.add_argument("--arch", required=True, choices=MACHINE)
    pack.add_argument("--bin-dir", required=True, type=Path)
    pack.add_argument("--out-dir", required=True, type=Path)
    both = commands.add_parser("package-all", help="stage six archives from both Linux musl targets")
    both.add_argument("--target-dir", required=True, type=Path, help="Cargo target root containing both triples")
    both.add_argument("--out-dir", required=True, type=Path,
                      help="fresh path in an existing directory; use a single writer for this output")
    merge = commands.add_parser("collect", help="combine two sets of packaged Linux archives without repacking")
    merge.add_argument("--amd64-dir", required=True, type=Path, help="directory containing only the three amd64 archives")
    merge.add_argument("--arm64-dir", required=True, type=Path, help="directory containing only the three arm64 archives")
    merge.add_argument("--out-dir", required=True, type=Path,
                       help="fresh path in an existing directory; use a single writer for this output")
    prep = commands.add_parser("prepare", help="bundle both Agents and generate the SHA256SUMS.txt manifest")
    prep.add_argument("--archives-dir", required=True, type=Path)
    prep.add_argument("--out-dir", required=True, type=Path)
    check = commands.add_parser("verify", help="check the complete release layout, binaries and SHA-256 digests")
    check.add_argument("--release-dir", required=True, type=Path)
    check.add_argument("--record", type=Path, help="write a pinned build record outside the release directory")
    return parser.parse_args()


def main():
    args = options()
    try:
        match args.command:
            case "package":
                package(args.arch, args.bin_dir, args.out_dir)
            case "package-all":
                package_all(args.target_dir, args.out_dir)
            case "collect":
                collect(args.amd64_dir, args.arm64_dir, args.out_dir)
            case "prepare":
                prepare(args.archives_dir, args.out_dir)
            case "verify":
                if args.record:
                    verify_release_record(args.release_dir, args.record)
                else:
                    verify(args.release_dir)
        print(f"release preflight {args.command}: OK")
        return 0
    except ReleaseError as err:
        print(f"release preflight: {err}", file=sys.stderr)
    except (OSError, UnicodeError):
        # File operations must not print paths or input material on failure.
        print("release preflight: could not read or stage the required release files", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
