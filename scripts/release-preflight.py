#!/usr/bin/env python3
"""Local, fail-closed Community release packaging; does not publish anything."""

import argparse
import contextlib
import gzip
import hashlib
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
PUBLIC_ARCHIVES = {f"relvo-linux-{arch}.tar.gz": ("relvo", arch) for arch in MACHINE}
BUNDLE_MAGIC = b"RVPKG02\0"
BUNDLE_FOOTER = struct.Struct("<8sQQ32s32s")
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


def verify_archive(path, binary, arch, *, carrier=False, pin=None):
    """Validate the exact USTAR layout and return the first executable's SHA-256.

    Raw internal build archives contain a single native executable. A final
    public carrier additionally contains both verified native Agent byte ranges.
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

            if not carrier and member.size >= BUNDLE_FOOTER.size:
                f.seek(tarfile.BLOCKSIZE + member.size - BUNDLE_FOOTER.size)
                if f.read(len(BUNDLE_MAGIC)) == BUNDLE_MAGIC:
                    raise ReleaseError("raw build executable already contains an Agent bundle")
            agent_digests = verify_carrier(f, member.size, arch, pin) if carrier else None
            f.seek(tarfile.BLOCKSIZE)
            digest = payload_digest(f, member.size, pin=None if carrier else pin)
            tail = f.read(2 * tarfile.RECORDSIZE + 1)
            if (len(tail) < 2 * tarfile.BLOCKSIZE or any(tail)
                    or len(tail) > 2 * tarfile.RECORDSIZE
                    or len(tail) % tarfile.BLOCKSIZE != 0):
                raise ReleaseError(f"{path.name} has extra archive entries or invalid padding")
            return (digest, agent_digests) if carrier else digest
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error, struct.error):
        raise ReleaseError(f"cannot validate release archive {path.name}") from None


def region_digest(stream, size, *, pin=None):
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
    return digest.hexdigest()


def payload_digest(stream, size, *, pin=None):
    digest = region_digest(stream, size, pin=pin)
    pad = -size % tarfile.BLOCKSIZE
    if stream.read(pad) != bytes(pad):
        raise ReleaseError("invalid archive payload padding")
    return digest


def verify_carrier(f, size, arch, pin):
    start = tarfile.BLOCKSIZE
    if size < BUNDLE_FOOTER.size + 3 * 64:
        raise ReleaseError("missing embedded Agent set")
    f.seek(start + size - BUNDLE_FOOTER.size)
    magic, amd_len, arm_len, amd_digest, arm_digest = BUNDLE_FOOTER.unpack(f.read(BUNDLE_FOOTER.size))
    host_len = size - BUNDLE_FOOTER.size - amd_len - arm_len
    if magic != BUNDLE_MAGIC or min(host_len, amd_len, arm_len) < 64:
        raise ReleaseError("invalid embedded Agent footer or lengths")
    f.seek(start)
    validate_native(f, host_len, arch, "unified host", start)
    f.seek(start)
    region_digest(f, host_len, pin=pin)
    agents = {}
    offset = start + host_len
    for target, length, expected in zip(MACHINE, (amd_len, arm_len), (amd_digest, arm_digest), strict=True):
        f.seek(offset)
        validate_native(f, length, target, "embedded Agent", offset)
        f.seek(offset)
        digest = region_digest(f, length, pin=pin)
        if digest != expected.hex():
            raise ReleaseError(f"invalid bundled Agent digest for {target}")
        agents[target] = digest
        offset += length
    return agents


def append_carriers(source, stage):
    # Verify every internal architecture build before repackaging. Keep the
    # six inputs private and copy only the two public carriers to the output.
    digests = {name: verify_archive(source / name, binary, arch)
               for name, (binary, arch) in ARCHIVES.items()}
    agent_paths = [source / f"relvo-agent-linux-{arch}.tar.gz" for arch in MACHINE]
    agent_sizes = []
    for path in agent_paths:
        with gzip.open(path, "rb") as stream:
            agent_sizes.append(tarfile.TarInfo.frombuf(stream.read(512), "utf-8", "strict").size)
    footer = BUNDLE_FOOTER.pack(BUNDLE_MAGIC, *agent_sizes,
                               *(bytes.fromhex(digests[path.name]) for path in agent_paths))
    for arch in MACHINE:
        name = f"relvo-linux-{arch}.tar.gz"
        with gzip.open(source / name, "rb") as host, tempfile.TemporaryFile() as carrier:
            member = tarfile.TarInfo.frombuf(host.read(512), "utf-8", "strict")
            total = member.size + sum(agent_sizes) + len(footer)
            if total > MAX_BINARY:
                raise ReleaseError("unified carrier exceeds size limit")
            copy_region(host, carrier, member.size)
            for path, length in zip(agent_paths, agent_sizes, strict=True):
                with gzip.open(path, "rb") as agent:
                    agent.seek(512)
                    copy_region(agent, carrier, length)
            carrier.write(footer)
            carrier.seek(0)
            member.size = total
            with (stage / name).open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as gz, \
                    tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                tar.addfile(member, carrier)
        verify_archive(stage / name, "relvo", arch, carrier=True)


def copy_region(src, dst, length):
    while length:
        chunk = src.read(min(length, 128 * 1024))
        if not chunk:
            raise ReleaseError("truncated release payload")
        dst.write(chunk)
        length -= len(chunk)


def require_exact(directory, wanted):
    actual = {p.name for p in directory.iterdir()}
    missing = sorted(wanted - actual)
    if missing:
        raise ReleaseError(f"missing release files: {', '.join(missing)}")
    if actual != wanted:
        raise ReleaseError("unexpected files in release input; use a clean artifacts directory")


def expected_manifest(archive_dir, *, inspect, pin=None):
    lines = []
    reference = None
    for archive, (binary, arch) in sorted(PUBLIC_ARCHIVES.items()):
        path = archive_dir / archive
        if inspect:
            _, agents = verify_archive(path, binary, arch, carrier=True, pin=pin)
            if reference is not None and agents != reference:
                raise ReleaseError("embedded Agent sets do not match across architectures")
            reference = agents
        else:
            regular(path, MAX_ARCHIVE)
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        lines.append(f"{digest}  {archive}\n")
    return "".join(lines).encode("ascii")


def verify(release, *, pin=None):
    require_exact(release, {*PUBLIC_ARCHIVES, MANIFEST})
    regular(release / MANIFEST, 8192)
    if (release / MANIFEST).read_bytes() != expected_manifest(release, inspect=True, pin=pin):
        raise ReleaseError("manifest does not match the exact two unified release archives")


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
        append_carriers(source, stage)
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
    prep = commands.add_parser("prepare", help="construct two single-file carriers and generate SHA256SUMS.txt")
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
