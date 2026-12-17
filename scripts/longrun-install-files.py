#!/usr/bin/env python3
"""Transactional local file replacement; called only after verification.

Does not touch databases, uploads, knowledge, reports, tool definitions, roles,
skills or existing Pi session directories. No network operations.
"""
import json
import os
from pathlib import Path
import shutil
import sys


def install(mode, source, target, backup, stage):
    manifest = backup / "manifest.json"
    if mode in {"prepare", "prepare-ui"}:
        ui_only = mode == "prepare-ui"
        roots = (["web/templates", "web/static/css", "web/static/js", "web/static/vendor", "web/static/i18n"] if ui_only else
                 ["cmd", "internal", "web/frontend", "web/templates", "web/static", "runtime/pi/src", "runtime/pi/test", "runtime/pi/dist"])
        skip = {"node_modules", "test-results", "playwright-report", ".vite", ".git", "data", "tmp"}
        mapping = {}
        for root in roots:
            for path in (source / root).rglob("*"):
                if path.is_file() and not any(part in skip for part in path.relative_to(source).parts):
                    mapping[str(path.relative_to(source))] = str(path)
        extras = (["internal/app/app.go", "internal/app/frontend_routes_test.go", "internal/app/template_render_test.go", "web/static/favicon.ico", "web/static/logo.png", "web/static/site.webmanifest"] if ui_only else
                  ["go.mod", "go.sum", "config.example.yaml", "runtime/pi/package.json", "runtime/pi/package-lock.json", "runtime/pi/tsconfig.json", "agents/orchestrator-plan-execute.md", "LONGRUN_README.md", "scripts/verify-longrun.sh", "scripts/install-longrun.sh", "scripts/longrun-install-files.py", "scripts/test_longrun_install_files.py", "scripts/test-longrun-http.py"])
        for name in extras:
            mapping[name] = str(source / name)
        if not ui_only:
            worker = Path((source / ".longrun-build/worker-path.txt").read_text().strip())
            bundle = worker.parent.parent
            bundle.relative_to(source / "runtime/pi/.builds")
            # Only skip an existing immutable bundle if it was completely prepared.
            installed_bundle = target / bundle.relative_to(source)
            if not ((installed_bundle / ".ready").is_file() and (installed_bundle / "dist/worker.js").is_file()):
                for path in bundle.rglob("*"):
                    if path.is_file():
                        mapping[str(path.relative_to(source))] = str(path)
        mapping["cyberstrike-ai"] = str(source / ".longrun-build/cyberstrike-ai")
        if not ui_only:
            mapping["config.yaml"] = str(stage / "config.yaml")
        entries = []
        for name, src in sorted(mapping.items()):
            dst = target / name
            if not dst.resolve().is_relative_to(target.resolve()) or dst.is_symlink():
                raise RuntimeError(f"Unsupported destination link: {name}")
            if not Path(src).is_file():
                raise RuntimeError(f"Missing prepared input: {name}")
            existed = dst.exists()
            if existed:
                saved = backup / "files" / name
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dst, saved)
            entries.append({"name": name, "source": src, "existed": existed})
        manifest.write_text(json.dumps(entries, ensure_ascii=False, indent=2))
        print(f"Prepared {len(entries)} files; existing user data excluded.")
        return
    entries = json.loads(manifest.read_text())
    for item in entries:
        dst = target / item["name"]
        if mode == "rollback" and not item["existed"]:
            dst.unlink(missing_ok=True)
            continue
        src = backup / "files" / item["name"] if mode == "rollback" else Path(item["source"])
        dst.parent.mkdir(parents=True, exist_ok=True)
        temporary = dst.with_name(dst.name + ".longrun-new")
        shutil.copy2(src, temporary)
        os.replace(temporary, dst)
    print(f"{mode}: {len(entries)} files")


if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] not in {"prepare", "prepare-ui", "apply", "rollback"}:
        raise SystemExit("usage: longrun-install-files.py prepare|prepare-ui|apply|rollback source target backup stage")
    install(sys.argv[1], *(Path(arg).resolve() for arg in sys.argv[2:]))
