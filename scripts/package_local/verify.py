"""Record build inputs and recheck them before packaging a release."""

import gzip
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib

TARGET = Path(os.environ["CARGO_TARGET_DIR"])
ROOT = Path(__file__).resolve().parents[2]
PREFLIGHT = [sys.executable, "-I", "-B", ROOT / "scripts/release-preflight.py"]
ARCHES = {"amd64": "x86_64-unknown-linux-musl", "arm64": "aarch64-unknown-linux-musl"}
NAMES = ("relvo", "relvo-agent", "relvo-panel")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def command(*args, cwd=None, timeout=120):
    result = subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, timeout=timeout,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    require(result.returncode == 0, f"{Path(args[0]).name} failed its release check")
    return result.stdout.strip()


def bounded(path, limit):
    require(path.is_file() and not path.is_symlink(), "expected a regular release input")
    with path.open("rb") as source:
        meta = os.fstat(source.fileno())
        require(stat.S_ISREG(meta.st_mode) and not path.is_symlink() and 0 < meta.st_size <= limit,
                "release input must be a bounded regular file")
        data = source.read(limit + 1)
    require(len(data) == meta.st_size, "release input changed during read")
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


ICONS = {
    ("icon", "image/x-icon", None): "favicon.ico",
    ("icon", "image/svg+xml", "any"): "relvo-icon.svg",
    ("apple-touch-icon", None, "512x512"): "relvo-icon-512.png",
}

FONT_LICENSES = {
    "OFL": "studio/OFL.txt",
    "SpaceGrotesk-LICENSE": "grid/SpaceGrotesk-LICENSE.txt",
}


class Entry(HTMLParser):
    def __init__(self, assets):
        super().__init__()
        self.assets = assets
        self.icons = {}
        self.modules = []
        self.styles = []
        self.bases = []

    def handle_starttag(self, tag, attrs):
        attrs_map = dict(attrs)
        require(len(attrs_map) == len(attrs), "duplicate web entry attribute")
        if tag == "base":
            self.bases.append(attrs_map.get("href"))
        if tag not in ("link", "script") or (tag == "script" and "src" not in attrs_map):
            return
        url = attrs_map.get("src" if tag == "script" else "href")
        require(url and url.startswith("./assets/") and url[2:] in self.assets,
                "missing or non-relative web entry reference")
        name = url[2:]
        rel = attrs_map.get("rel")
        if tag == "script":
            require(attrs_map.get("type") == "module" and name.endswith(".js"), "invalid web module")
            self.modules.append(name)
        elif rel == "stylesheet":
            require(name.endswith(".css"), "invalid web stylesheet")
            self.styles.append(name)
        elif rel == "modulepreload":
            require(name.endswith(".js"), "invalid web preload")
        else:
            source = ICONS.get((rel, attrs_map.get("type"), attrs_map.get("sizes")))
            require(source and source not in self.icons, "unexpected or duplicate web icon")
            icon = Path("web/src/assets/brand") / source
            require(re.fullmatch(rf"assets/{re.escape(icon.stem)}-[\w-]{{8}}{re.escape(icon.suffix)}",
                                 name, re.ASCII)
                    and self.assets[name] == sha(bounded(icon, 1 << 20)), "web icon differs from source")
            self.icons[source] = name


def validate_manifest(manifest, entry):
    # Include lazy routes and their CSS, which have no direct HTML references.
    require(isinstance(manifest, dict), "invalid Vite manifest")
    pending = ["index.html"]
    seen = set()
    files = {"index.html"}
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        item = manifest.get(key)
        require(isinstance(item, dict) and isinstance(item.get("file"), str), "missing Vite chunk")
        files.add(item["file"])
        for field in ("imports", "dynamicImports", "css", "assets"):
            paths = item.get(field, [])
            require(isinstance(paths, list) and all(isinstance(p, str) for p in paths),
                    "invalid Vite chunk references")
            if field in ("imports", "dynamicImports"):
                pending.extend(paths)
            else:
                files.update(paths)
    main = manifest["index.html"]
    require(files == entry.assets.keys(), "web output differs from Vite dependency tree")
    require(main.get("isEntry") is True and entry.modules == [main["file"]]
            and entry.styles == main.get("css"), "web entry differs from Vite manifest")
    for source, name in entry.icons.items():
        item = manifest.get(f"src/assets/brand/{source}")
        require(isinstance(item, dict) and item.get("file") == name and name in main.get("assets", []),
                "web icons differ from Vite manifest")


def web_assets(*, check_manifest=False):
    dist = Path("web/dist")
    require(not dist.is_symlink() and not (dist / "assets").is_symlink(), "invalid web root")
    expected = {".gitkeep", "assets", "index.html"}
    if check_manifest:
        expected.add("vite-manifest.json")
    marker = dist / ".gitkeep"
    require({p.name for p in dist.iterdir()} == expected and marker.is_file()
            and not marker.is_symlink() and marker.stat().st_size == 0, "unexpected web output")
    html = bounded(dist / "index.html", 1 << 20)
    assets = {"index.html": sha(html)}
    licenses = FONT_LICENSES.copy()
    for path in sorted((dist / "assets").iterdir()):
        if path.suffix == ".txt":
            match = re.fullmatch(r"(.+)-[\w-]{8}\.txt", path.name, re.ASCII)
            source = match and licenses.pop(match[1], None)
            require(source, "unexpected web asset")
            data = bounded(path, 64 << 10)
            require(data == bounded(Path("web/src/themes") / source, 64 << 10), "font license differs from source")
            assets[f"assets/{path.name}"] = sha(data)
            continue
        require(re.fullmatch(r"[\w.-]+-[\w-]{8}\.(css|js|woff2|svg|png|ico|webp)", path.name, re.ASCII),
                "unexpected web asset")
        assets[f"assets/{path.name}"] = sha(bounded(path, 10 << 20))
    entry = Entry(assets)
    entry.feed(html.decode())
    entry.close()
    require(b"__RELVO_BOOT__" in html and entry.bases == ["__RELVO_ASSET_BASE__/"]
            and entry.modules and entry.styles, "web entry incomplete")
    images = {name for name in assets if name.endswith((".ico", ".svg", ".png"))}
    require(entry.icons.keys() == set(ICONS.values()) and images == set(entry.icons.values()),
            "missing or unexpected web icons")
    if check_manifest:
        validate_manifest(json.loads(bounded(dist / "vite-manifest.json", 1 << 20)), entry)
    return assets


def web_digest(assets):
    return sha(json.dumps(assets, sort_keys=True).encode())


def check_checkout(revision):
    require(Path.cwd() == ROOT and re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", revision)
            and command("git", "rev-parse", "--verify", "HEAD") == revision.encode(),
            "use the exact build commit for all release tools")
    require(not command("git", "status", "--porcelain", "--", "."), "release checkout changed")
    require(TARGET.is_absolute() and TARGET.resolve(strict=True) == TARGET and TARGET.is_dir(),
            "expected an absolute build directory without symlinks")
    meta = TARGET.stat()
    require(meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o700,
            "use a private build directory owned by the release operator")


def inspect(revision, *, run_native):
    check_checkout(revision)
    pin = os.environ.get("RELVO_RELEASE_PUBKEY", "")
    require(not pin or re.fullmatch("[0-9a-f]{64}", pin), "unexpected release verification key format")
    version = tomllib.loads(bounded(Path("Cargo.toml"), 1 << 20).decode())["workspace"]["package"]["version"]
    assets = web_assets()
    binaries = {}
    for arch, triple in ARCHES.items():
        for name in NAMES:
            path = TARGET / triple / "release" / name
            raw = bounded(path, 256 << 20)
            if pin and name in {"relvo-panel", "relvo-agent"}:
                require(pin.encode() in raw, f"release verification key missing from {name}/{arch}")
            require(b"(NEEDED)" not in command("readelf", "-d", path),
                    f"unexpected shared object dependency in {name}/{arch}")
            if name == "relvo-panel":
                require(all(asset.encode() in raw for asset in assets),
                        f"missing embedded web asset name in {name}/{arch}")
            if run_native and arch == "amd64":
                output = command(path, "--version", timeout=10)
                require(output == f"{name} {version}".encode(), f"version mismatch for {name}")
            binaries[f"{name}-linux-{arch}"] = {"bytes": len(raw), "sha256": sha(raw)}
    return {
        "revision": revision, "version": version,
        "release_key_sha256": sha(bytes.fromhex(pin)) if pin else None,
        "profile": "Linux musl, release, locked, mimalloc, per-product",
        "rustc": command("rustc", "--version").decode(),
        "cargo": command(os.fsdecode(command("rustup", "which", "cargo")), "--version").decode(),
        "zig": command("zig", "version").decode(), "node": command("node", "--version").decode(),
        "cargo_lock_sha256": sha(bounded(Path("Cargo.lock"), 4 << 20)),
        "npm_lock_sha256": sha(bounded(Path("web/package-lock.json"), 4 << 20)),
        "installer_sha256": sha(bounded(Path("deploy/install.sh"), 1 << 20)),
        "web_assets_sha256": assets, "binaries": binaries,
    }


def compare_archives(archives, expected):
    # Preflight verifies the archive layout and any bundled Agent payloads.
    # Additionally bind those bytes to the earlier approved raw products.
    for stem, identity in expected["binaries"].items():
        path = archives / f"{stem}.tar.gz"
        with gzip.open(path, "rb") as source:
            header = source.read(512)
            data = source.read(identity["bytes"])
        require(len(header) == 512 and len(data) == identity["bytes"] and sha(data) == identity["sha256"],
                f"archive differs from approved binary for {stem}")


def record(revision, expected_web_digest):
    report = inspect(revision, run_native=True)
    require(web_digest(report["web_assets_sha256"]) == expected_web_digest,
            "web output changed during compilation")
    with tempfile.TemporaryDirectory(dir=TARGET) as temp:
        archives = Path(temp) / "check"
        command(*PREFLIGHT, "package-all", "--target-dir", TARGET, "--out-dir", archives)
        compare_archives(archives, report)
    check_checkout(revision)
    data = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    with (TARGET / f"verified-{revision}.json").open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(data)
    print(f"Verified six release binaries and {len(report['web_assets_sha256'])} web assets.")
    print(f"Build commit {revision}")
    print(f"Build report SHA-256 {sha(data)}")


def approved_build(revision, report_sha256):
    check_checkout(revision)
    report = TARGET / f"verified-{revision}.json"
    require(report.is_file() and not report.is_symlink(), "expected a regular build report")
    with report.open("rb") as source:
        meta = os.fstat(source.fileno())
        require(stat.S_ISREG(meta.st_mode) and not report.is_symlink() and meta.st_nlink == 1
                and meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o600,
                "expected a private build report owned by the release operator")
        data = source.read((1 << 20) + 1)
    require(0 < len(data) <= (1 << 20) and sha(data) == report_sha256,
            "build report differs from the recorded SHA-256")
    expected = json.loads(data)
    require(isinstance(expected, dict) and expected.get("revision") == revision,
            "build report belongs to another revision")
    require(inspect(revision, run_native=False) == expected, "release inputs changed, rebuild first")
    return expected


def package(revision, report_sha256, out):
    expected = approved_build(revision, report_sha256)
    require(out.is_absolute() and not out.exists() and not out.is_symlink(),
            "a fresh absolute output directory is required")
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp)
        command(*PREFLIGHT, "package-all", "--target-dir", TARGET, "--out-dir", stage / "inputs")
        compare_archives(stage / "inputs", expected)
        ready = stage / "verified"
        ready.mkdir()
        release = ready / "archives"
        check_checkout(revision)
        command(*PREFLIGHT, "prepare", "--archives-dir", stage / "inputs",
                "--out-dir", release)
        command(*PREFLIGHT, "verify", "--release-dir", release)
        compare_archives(release, expected)
        command("sha256sum", "--check", "SHA256SUMS.txt", cwd=release)
        deploy = ready / "deploy"
        deploy.mkdir()
        installer = deploy / "install.sh"
        shutil.copy2(Path("deploy/install.sh"), installer)
        require(sha(bounded(installer, 1 << 20)) == expected["installer_sha256"],
                "installer differs from the approved checkout")
        verifier = runpy.run_path(str(ROOT / "scripts/test-release-preflight.py"))["verify_installer"]
        for arch in ARCHES:
            verifier(deploy, release, arch)
        expected["verified"] = {
            "build_report_sha256": report_sha256,
            "sha256sums_sha256": sha(bounded(release / "SHA256SUMS.txt", 8192)),
            "offline_installer_arch_branches": list(ARCHES),
            "native_version_checks": ["amd64"], "arm64_execution": False,
        }
        (ready / "verification.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")
        require(not out.exists() and not out.is_symlink(), "output path changed while packaging")
        ready.rename(out)
    print("Verified the SHA-256 manifest, all two unified archives and both offline installer branches.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "check":
            check_checkout(sys.argv[2])
        elif sys.argv[1:] == ["web"]:
            print(web_digest(web_assets(check_manifest=True)))
        elif len(sys.argv) == 4 and sys.argv[1] == "build":
            record(sys.argv[2], sys.argv[3])
        elif len(sys.argv) == 5 and sys.argv[1] == "package":
            package(sys.argv[2], sys.argv[3], Path(sys.argv[4]))
        else:
            sys.exit("Run scripts/package-local.sh from the repository root")
    except (OSError, subprocess.SubprocessError, UnicodeError, AssertionError):
        sys.exit("Release verification failed during local file or subprocess checks")
    except ValueError as error:
        sys.exit(f"Release verification failed. {error}")
