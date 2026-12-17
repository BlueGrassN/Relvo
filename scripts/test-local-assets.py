#!/usr/bin/env python3
"""Exercise the local release asset gate with a minimal Vite output tree."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "package_local/verify.py"
WEB = SCRIPT.parents[2] / "web"
ICONS = ("favicon.ico", "relvo-icon.svg", "relvo-icon-512.png")
MODULE = "assets/index-abcdefgh.js"
STYLES = "assets/index-a_bc-def.css"
LAZY = "assets/Page-AB12_3-Z.js"


class LocalAssets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dist = self.root / "web/dist"
        (self.dist / "assets").mkdir(parents=True)
        (self.dist / ".gitkeep").touch()
        for name in (MODULE, STYLES, LAZY):
            (self.dist / name).write_bytes(b"fixture")
        self.index = self.dist / "index.html"
        html = (WEB / "index.html").read_text()
        html = html.replace("/src/main.tsx", f"./{MODULE}").replace(
            "</head>", f'<link rel="stylesheet" href="./{STYLES}"></head>')
        self.main = {"file": MODULE, "isEntry": True, "css": [STYLES],
                     "dynamicImports": ["Page.tsx"], "assets": []}
        self.manifest = {"index.html": self.main, "Page.tsx": {"file": LAZY, "imports": ["index.html"]}}
        self.images = {}
        for icon in ICONS:
            src = Path("src/assets/brand") / icon
            name = f"assets/{src.stem}-aB_0z-X1{src.suffix}"
            (self.root / "web" / src.parent).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(WEB / src, self.root / "web" / src)
            shutil.copyfile(WEB / src, self.dist / name)
            html = html.replace(f"./{src}?no-inline", f"./{name}").replace(f"./{src}", f"./{name}")
            self.images[icon] = name
            self.main["assets"].append(name)
            self.manifest[str(src)] = {"file": name}
        self.index.write_text(html)

    def verify(self, failure=None):
        (self.dist / "vite-manifest.json").write_text(json.dumps(self.manifest))
        result = subprocess.run(
            [sys.executable, "-B", SCRIPT, "web"], cwd=self.root, text=True,
            env={**os.environ, "CARGO_TARGET_DIR": str(self.root)}, capture_output=True, timeout=5,
        )
        if failure:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(failure, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_digest_covers_all_embedded_files_and_excludes_build_metadata(self):
        names = ["index.html", MODULE, STYLES, LAZY, *self.images.values()]
        expected = {name: hashlib.sha256((self.dist / name).read_bytes()).hexdigest() for name in names}
        digest = self.verify()
        self.assertEqual(digest, hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest())
        (self.dist / LAZY).write_bytes(b"updated")
        self.assertNotEqual(self.verify(), digest)

    def test_theme_art_must_be_referenced_by_the_build(self):
        name = "assets/globe-day-aB_0z-X1.webp"
        (self.dist / name).write_bytes(b"theme fixture")
        self.verify("web output differs from Vite dependency tree")
        self.manifest["Page.tsx"]["assets"] = [name]
        self.verify()

    def test_only_original_font_licenses_referenced_by_the_build_are_accepted(self):
        names = ["assets/OFL-aB_0z-X1.txt", "assets/SpaceGrotesk-LICENSE-_bc1234-.txt"]
        for name, src in zip(names, ("studio/OFL.txt", "grid/SpaceGrotesk-LICENSE.txt")):
            path = self.root / "web/src/themes" / src
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(WEB / "src" / "themes" / src, path)
            shutil.copyfile(path, self.dist / name)
        self.verify("web output differs from Vite dependency tree")
        self.manifest["Page.tsx"]["assets"] = names
        self.verify()
        for name in names:
            with self.subTest(file=name):
                file = self.dist / name
                saved = file.read_bytes()
                file.write_bytes(b"modified")
                self.verify("font license differs from source")
                file.write_bytes(saved)
        for file in ("OFL-deadbeef.txt", "OFL-badhash.txt", "debug-aB_0z-X1.txt"):
            with self.subTest(file=file):
                path = self.dist / "assets" / file
                shutil.copyfile(WEB / "src/themes/studio/OFL.txt", path)
                self.verify("unexpected web asset")
                path.unlink()

    def test_rejects_substituted_or_absent_icons(self):
        for icon, name in self.images.items():
            with self.subTest(icon=icon):
                path = self.dist / name
                saved = path.read_bytes()
                path.write_bytes(b"replacement")
                self.verify("web icon differs from source")
                path.unlink()
                self.verify("web entry reference")
                path.write_bytes(saved)

    def test_rejects_wrong_url_type_duplicate_and_commented_links(self):
        html = self.index.read_text()
        name = self.images["favicon.ico"]
        tag = next(line for line in html.splitlines() if name in line)
        for changed, error in [
            (html.replace(f"./{name}", f"/{name}"), "web entry reference"),
            (html.replace(name, self.images["relvo-icon.svg"]), "web icon differs from source"),
            (html.replace("image/x-icon", "image/other"), "unexpected or duplicate web icon"),
            (html.replace(tag, tag + tag), "unexpected or duplicate web icon"),
            (html.replace(tag, f"<!--{tag}-->"), "missing or unexpected web icons"),
            (html.replace(f"./{MODULE}", f"./{LAZY}"), "web entry differs from Vite manifest"),
        ]:
            self.index.write_text(changed)
            self.verify(error)

    def test_rejects_unlisted_files_and_stale_chunks(self):
        for name, error in [
            ("other.ico", "unexpected web output"),
            ("assets/debug.map", "unexpected web asset"),
            ("assets/favicon-deadbeef.ico", "missing or unexpected web icons"),
            ("assets/stale-deadbeef.js", "web output differs from Vite dependency tree"),
        ]:
            with self.subTest(name=name):
                path = self.dist / name
                path.write_bytes(b"stale")
                self.verify(error)
                path.unlink()

    def test_rejects_links_and_special_files(self):
        path = self.dist / LAZY
        path.unlink()
        path.symlink_to(self.dist / MODULE)
        self.verify("regular release input")
        path.unlink()
        os.mkfifo(path)
        self.verify("regular release input")

    def test_rejects_incomplete_or_mismatched_manifest(self):
        self.manifest["src/assets/brand/favicon.ico"]["file"] = self.images["relvo-icon.svg"]
        self.verify("web icons differ from Vite manifest")
        del self.manifest["Page.tsx"]
        self.verify("missing Vite chunk")


if __name__ == "__main__":
    unittest.main(verbosity=2)
