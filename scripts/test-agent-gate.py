"""Exercise the release gate with isolated Rust module fixtures."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ExternalModules(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for folder in ("scripts", "web/dist", "web/src/locales/en", "web/src/locales/zh",
                       "crates/example/src"):
            (root / folder).mkdir(parents=True)
        (root / "web/dist/.gitkeep").touch()
        (root / "Cargo.toml").write_text('[profile.release]\npanic = "unwind"\n')
        (root / "Cargo.lock").touch()
        self.script = root / "scripts/agent-gate.sh"
        shutil.copyfile(Path(__file__).with_name("agent-gate.sh"), self.script)
        self.module = root / "crates/example/src/tests.rs"

    def scan(self, contents):
        self.module.write_text(contents)
        return subprocess.run(["bash", self.script, "release"], capture_output=True,
                              text=True, check=False, timeout=15)

    def test_inner_test_attribute_excludes_only_test_code(self):
        result = self.scan('#![cfg(test)]\nfn check() { panic!("test") }\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.scan('#![cfg(test)]\nunsafe fn check() {}\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Forbidden unsafe keyword", result.stderr)

    def test_production_panics_block_release_even_in_a_file_named_tests(self):
        for prefix in ("", "// #![cfg(test)]\n", '#![cfg(any(test, unix))]\n',
                       "#[cfg(test)]\nfn check() {}\n",
                       'const NOTICE: &str = r#"\n#![cfg(test)]\n"#;\n'):
            with self.subTest(prefix=prefix):
                result = self.scan(prefix + 'fn live() { panic!("production") }\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Forbidden panic/unwrap", result.stderr)


if __name__ == "__main__":
    unittest.main()
