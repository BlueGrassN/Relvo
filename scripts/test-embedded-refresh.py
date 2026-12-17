#!/usr/bin/env python3
"""Check incremental Community asset embedding with cached Cargo dependencies."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Keep the probe unchanged across builds. Expected bytes come from argv so they
# cannot trigger recompilation. A missing argument denotes a missing file.
PROBE = """#![forbid(unsafe_code)]
use relvo_panel::assets::{AssetSource, WebAssets};

fn main() {
    let mut expected = std::env::args().skip(1);
    for name in ["index.html", "assets/chunk.js"] {
        let bytes = expected.next().map(String::into_bytes);
        assert_eq!(AssetSource::Embed.read(name), bytes, "{name}");
        // Guard against accidentally exercising debug filesystem lookups.
        assert_eq!(WebAssets::compressed(name).is_some(), bytes.is_some());
    }
}
"""


def check(workspace):
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "deploy/install.sh"):
        (workspace / name).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, workspace / name)
    for name in ("crates", "proto"):
        shutil.copytree(ROOT / name, workspace / name)
    probe = workspace / "crates/relvo-panel/src/bin/embed-refresh.rs"
    probe.parent.mkdir(exist_ok=True)
    probe.write_text(PROBE, encoding="utf-8")

    dist = workspace / "web/dist"
    (dist / "assets").mkdir(parents=True)
    (dist / ".gitkeep").touch()
    index = dist / "index.html"
    chunk = dist / "assets/chunk.js"

    def build(*expected):
        print("Checking embedded bytes", expected, flush=True)
        subprocess.run(
            ["cargo", "run", "--quiet", "--locked", "--offline", "-p", "relvo-panel",
             "--features", "rust-embed/debug-embed", "--bin", "embed-refresh",
             "--target-dir", workspace / "target", "--", *expected],
            cwd=workspace, check=True,
        )

    build()
    index.write_bytes(b"shell-v1")
    build("shell-v1")
    # Adding a new name alone must invalidate the previous asset list.
    chunk.write_bytes(b"chunk-v1")
    build("shell-v1", "chunk-v1")
    index.write_bytes(b"shell-v2")
    build("shell-v2", "chunk-v1")
    chunk.unlink()
    build("shell-v2")


if __name__ == "__main__":
    parent = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="embed-refresh-", dir=parent) as scratch:
        check(Path(scratch))
    print("PASS: incremental panel builds reflected asset addition, update and removal")
