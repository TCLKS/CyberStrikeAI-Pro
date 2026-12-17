#!/usr/bin/env bash
# Restore the original UI on the already-upgraded 07effdc long-run installation.
# No reset, no database/config replacement, and no upstream download.
set -Eeuo pipefail
source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:-/root/CyberStrikeAI}"
service="${2:-cyberstrikeai.service}"
[[ $EUID -eq 0 ]] || { echo '请在 root 终端执行。' >&2; exit 1; }
target="$(realpath -- "$target")"
[[ "$source_root" != "$target" && -f "$target/config.yaml" && -x "$target/cyberstrike-ai" ]] || {
  echo '请解压到独立目录，并指定已有的 CyberStrikeAI 安装目录。' >&2; exit 1;
}
for program in go node python3 systemctl; do command -v "$program" >/dev/null; done
[[ "$(systemctl show "$service" -p WorkingDirectory --value)" == "$target" ]] || {
  echo '服务工作目录不匹配，未修改安装。' >&2; exit 1;
}
[[ "$(systemctl show "$service" -p ExecStart --value)" == *"$target/cyberstrike-ai"* ]] || {
  echo '服务程序路径不匹配，未修改安装。' >&2; exit 1;
}
python3 - "$source_root" "$target" <<'PY'
from pathlib import Path
import hashlib, sys
source, target = map(Path, sys.argv[1:])
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ''
allowed = {'ee70abcbd8004b30d43665a0fd3b97adf44e7d7caf84d6b7cff539ead97b5c5d', digest(source / 'internal/app/app.go')}
if digest(target / 'internal/app/app.go') not in allowed:
    raise SystemExit('当前路由源码与已验证的持续运行版不匹配；未修改安装。')
files = [source / 'go.mod', source / 'go.sum']
for folder in ('cmd', 'internal'):
    files += [p for p in (source / folder).rglob('*') if p.is_file() and p.suffix in ('.go', '.sql') and not p.name.endswith('_test.go')]
different = []
for p in files:
    relative = p.relative_to(source)
    if str(relative) == 'internal/app/app.go': continue
    if digest(p) != digest(target / relative): different.append(str(relative))
if different:
    raise SystemExit('后端源码存在额外差异，未修改安装：\n' + '\n'.join(different[:15]))
print('兼容性通过：除页面路由外，后端源码保持一致。')
PY
worker="$(python3 - "$target" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1]) / 'runtime/pi'
workers = [p for p in (root / '.builds').glob('*/dist/worker.js') if (p.parent.parent / '.ready').is_file()]
if workers:
    print(max(workers, key=lambda p: p.stat().st_mtime))
elif (root / 'dist/worker.js').is_file() and (root / 'node_modules').is_dir():
    print(root / 'dist/worker.js')
else:
    raise SystemExit('没有找到已安装的完整 Pi 运行包；未修改安装。')
PY
)"
cd "$source_root"
export GOMAXPROCS="${GOMAXPROCS:-2}"
export GOFLAGS="${GOFLAGS:-} -p=2"
printf '正在验证并编译原版界面修复；此阶段服务继续运行。\n'
node --check web/static/js/chat-continuous.js
node --check web/static/js/chat.js
node --check web/static/js/monitor.js
go test ./internal/app
python3 scripts/test_longrun_install_files.py
mkdir -p .longrun-build
go build -trimpath -o .longrun-build/cyberstrike-ai ./cmd/server
python3 scripts/test-longrun-http.py --worker-path "$worker" --report .longrun-build/original-ui-http.json
backup="$(mktemp -d "${target}-original-ui-backup.XXXXXX")"
chmod 700 "$backup"
python3 scripts/longrun-install-files.py prepare-ui "$source_root" "$target" "$backup" "$source_root"
stopped=0
rollback() {
  local code=$?
  trap - ERR
  if [[ $stopped -eq 1 ]]; then
    systemctl stop "$service" || true
    python3 "$source_root/scripts/longrun-install-files.py" rollback "$source_root" "$target" "$backup" "$source_root"
    systemctl start "$service" || true
  fi
  printf '修复未完成，已尝试恢复原文件。备份：%s\n' "$backup" >&2
  exit "$code"
}
trap rollback ERR
stopped=1
systemctl stop "$service"
python3 scripts/longrun-install-files.py apply "$source_root" "$target" "$backup" "$source_root"
systemctl start "$service"
sleep 3
systemctl is-active --quiet "$service"
stopped=0
trap - ERR
printf '\n原版界面修复完成；后端持续运行功能保留。请按 Ctrl+F5 强制刷新。\n备份：%s\n' "$backup"
printf '本次未改 Git 历史。请将这份修正版源码更新到 CyberStrikeAI-Pro，避免后续更新覆盖。\n'
