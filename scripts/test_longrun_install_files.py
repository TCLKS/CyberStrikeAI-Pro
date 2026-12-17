#!/usr/bin/env python3
"""Exercise replacement and rollback against isolated fixture installations."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("installer", Path(__file__).with_name("longrun-install-files.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallFilesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.target, self.backup, self.stage = [self.root / name for name in ("source", "target", "backup", "stage")]
        for directory in (self.source, self.target, self.backup, self.stage):
            directory.mkdir()
        extras = ["go.mod", "go.sum", "config.example.yaml", "runtime/pi/package.json", "runtime/pi/package-lock.json", "runtime/pi/tsconfig.json", "agents/orchestrator-plan-execute.md", "LONGRUN_README.md", "scripts/verify-longrun.sh", "scripts/install-longrun.sh", "scripts/longrun-install-files.py", "scripts/test_longrun_install_files.py", "scripts/test-longrun-http.py"]
        for name in extras + ["internal/existing.go", "internal/new.go", "web/static/app/index.html", "runtime/pi/.builds/fixture/.ready", "runtime/pi/.builds/fixture/dist/worker.js", "runtime/pi/.builds/fixture/node_modules/dependency/index.js"]:
            self.write(self.source / name, "new:" + name)
        self.write(self.source / ".longrun-build/cyberstrike-ai", "new program")
        (self.source / ".longrun-build/cyberstrike-ai").chmod(0o755)
        self.write(self.source / ".longrun-build/worker-path.txt", str(self.source / "runtime/pi/.builds/fixture/dist/worker.js"))
        self.write(self.stage / "config.yaml", "agent: {task_timeout_minutes: 0}\n")
        self.originals = {"internal/existing.go": "original source", "config.yaml": "agent: {task_timeout_minutes: 600}\n", "cyberstrike-ai": "original program", "data/database.db": "live data", "roles/custom.yaml": "custom role", "skills/custom/SKILL.md": "custom skill", "knowledge/document.txt": "knowledge", "outputs/report.txt": "report"}
        for name, content in self.originals.items():
            self.write(self.target / name, content)
        (self.target / "config.yaml").chmod(0o640)
        # These must not leak into the replacement, even when present in source.
        for name in ["data/database.db", "roles/custom.yaml", "skills/custom/SKILL.md", "web/frontend/node_modules/dependency/index.js"]:
            self.write(self.source / name, "must not install")

    @staticmethod
    def write(path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run_mode(self, mode):
        installer.install(mode, self.source, self.target, self.backup, self.stage)

    def test_apply_and_rollback_preserve_user_data(self):
        self.run_mode("prepare")
        for name, original in self.originals.items():
            self.assertEqual((self.target / name).read_text(), original)
        self.write(self.target / "data/database.db", "data changed after backup")
        self.run_mode("apply")
        self.assertEqual((self.target / "cyberstrike-ai").read_text(), "new program")
        self.assertEqual((self.target / "cyberstrike-ai").stat().st_mode & 0o777, 0o755)
        self.assertIn("task_timeout_minutes: 0", (self.target / "config.yaml").read_text())
        self.assertTrue((self.target / "runtime/pi/.builds/fixture/node_modules/dependency/index.js").is_file())
        self.assertFalse((self.target / "web/frontend/node_modules/dependency/index.js").exists())
        self.assertEqual((self.target / "roles/custom.yaml").read_text(), "custom role")
        self.run_mode("rollback")
        self.assertEqual((self.target / "data/database.db").read_text(), "data changed after backup")
        for name, original in self.originals.items():
            if name != "data/database.db":
                self.assertEqual((self.target / name).read_text(), original)
        self.assertEqual((self.target / "config.yaml").stat().st_mode & 0o777, 0o640)
        self.assertFalse((self.target / "internal/new.go").exists())
        self.assertFalse((self.target / "runtime/pi/.builds/fixture/dist/worker.js").exists())

    def test_rejects_destination_link_before_apply(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.target / "web").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "Unsupported destination link"):
            self.run_mode("prepare")
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((self.target / "cyberstrike-ai").read_text(), "original program")

    def test_ui_repair_preserves_backend_runtime_and_config_then_rolls_back(self):
        names = ["internal/app/app.go", "internal/app/frontend_routes_test.go", "internal/app/template_render_test.go", "web/static/favicon.ico", "web/static/logo.png", "web/static/site.webmanifest", "web/templates/index.html", "web/static/js/chat-continuous.js", "web/static/css/chat-continuous.css"]
        for name in names:
            self.write(self.source / name, "restored:" + name)
        self.write(self.target / "internal/app/app.go", "React routes")
        self.write(self.target / "runtime/pi/.builds/current/dist/worker.js", "existing worker")
        # UI repair must not depend on or deploy a newly-built runtime bundle.
        (self.source / ".longrun-build/worker-path.txt").unlink()
        installer.install("prepare-ui", self.source, self.target, self.backup, self.stage)
        self.run_mode("apply")
        self.assertEqual((self.target / "internal/app/app.go").read_text(), "restored:internal/app/app.go")
        self.assertTrue((self.target / "web/templates/index.html").is_file())
        self.assertEqual((self.target / "config.yaml").read_text(), self.originals['config.yaml'])
        self.assertEqual((self.target / "internal/existing.go").read_text(), "original source")
        self.assertEqual((self.target / "runtime/pi/.builds/current/dist/worker.js").read_text(), "existing worker")
        self.assertFalse((self.target / "internal/new.go").exists())
        self.run_mode("rollback")
        self.assertEqual((self.target / "internal/app/app.go").read_text(), "React routes")
        self.assertFalse((self.target / "web/templates/index.html").exists())
        for name, value in self.originals.items():
            self.assertEqual((self.target / name).read_text(), value)

    def test_repairs_an_incomplete_runtime_bundle(self):
        self.write(self.target / "runtime/pi/.builds/fixture/dist/worker.js", "incomplete bundle")
        self.run_mode("prepare")
        self.run_mode("apply")
        self.assertTrue((self.target / "runtime/pi/.builds/fixture/.ready").is_file())
        self.assertTrue((self.target / "runtime/pi/.builds/fixture/node_modules/dependency/index.js").is_file())
        self.run_mode("rollback")
        self.assertEqual((self.target / "runtime/pi/.builds/fixture/dist/worker.js").read_text(), "incomplete bundle")


if __name__ == "__main__":
    unittest.main()
