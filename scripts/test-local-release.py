#!/usr/bin/env python3
"""Exercise the build approval handoff with disposable reports and no signing material."""
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parent / "package_local/verify.py"
REVISION = "b" * 40


class Approval(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.target = self.root / "products"
        self.target.mkdir(mode=0o700)
        with patch.dict(os.environ, CARGO_TARGET_DIR=str(self.target)):
            self.verify = runpy.run_path(str(SCRIPT))["record"].__globals__
        self.verify.update(ROOT=Path.cwd(), command=self.command)
        self.head = REVISION
        self.status = b""
        self.report = self.target / f"verified-{REVISION}.json"
        self.payload = b"fixture program"
        self.data = {
            "revision": REVISION, "web_assets_sha256": {},
            "binaries": {
                f"{name}-linux-{arch}": {
                    "bytes": len(self.payload), "sha256": hashlib.sha256(self.payload).hexdigest()
                }
                for name in self.verify["NAMES"] for arch in self.verify["ARCHES"]
            },
        }
        self.inspect = Mock(return_value=self.data)
        self.verify["inspect"] = self.inspect
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.verify["record"](REVISION, self.verify["web_digest"]({}))
        self.digest = hashlib.sha256(self.report.read_bytes()).hexdigest()
        self.assertIn(f"Build report SHA-256 {self.digest}", output.getvalue())
        self.approve = self.verify["approved_build"]

    def command(self, *args):
        if args == ("git", "rev-parse", "--verify", "HEAD"):
            return self.head.encode()
        if args == ("git", "status", "--porcelain", "--", "."):
            return self.status
        self.assertEqual(args[:5], (*self.verify["PREFLIGHT"], "package-all"))
        stage = args[-1]
        stage.mkdir()
        for stem in self.data["binaries"]:
            with gzip.open(stage / f"{stem}.tar.gz", "wb") as archive:
                archive.write(bytes(512) + self.payload)

    def test_approved_build_rechecks_products_without_executing_them(self):
        self.assertEqual(self.report.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.approve(REVISION, self.digest), self.data)
        self.inspect.assert_called_with(REVISION, run_native=False)

    def test_checkout_must_match_during_approval(self):
        self.head = "a" * 40
        with self.assertRaisesRegex(ValueError, "exact build commit"):
            self.approve(REVISION, self.digest)
        self.head = REVISION
        self.status = b" M scripts/package_local/verify.py"
        with self.assertRaisesRegex(ValueError, "checkout changed"):
            self.approve(REVISION, self.digest)

    def test_report_digest_and_revision_are_separate_checks(self):
        self.report.write_text(json.dumps({**self.data, "revision": "c" * 40}))
        with self.assertRaisesRegex(ValueError, "recorded SHA-256"):
            self.approve(REVISION, self.digest)
        changed = hashlib.sha256(self.report.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "another revision"):
            self.approve(REVISION, changed)

    def test_report_and_directory_have_private_modes(self):
        self.target.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "private build directory"):
            self.approve(REVISION, self.digest)
        self.target.chmod(0o700)
        self.report.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private build report"):
            self.approve(REVISION, self.digest)

    def test_updated_products_require_a_new_build(self):
        self.data["binaries"].pop("relvo-agent-linux-amd64")
        with self.assertRaisesRegex(ValueError, "inputs changed"):
            self.approve(REVISION, self.digest)


if __name__ == "__main__":
    unittest.main()
