#!/usr/bin/env bash
# Standard systemd installation: program/config/data remain in the existing directory.
# Build and verify before stopping the service. Never fetch an upstream branch.
set -Eeuo pipefail
source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:-/root/CyberStrikeAI}"
service="${2:-cyberstrikeai.service}"
[[ $EUID -eq 0 ]] || { echo '请在 root 终端运行此升级脚本。' >&2; exit 1; }
target="$(realpath -- "$target")"
[[ "$target" != "$source_root" && -f "$target/config.yaml" && -x "$target/cyberstrike-ai" ]] || {
  echo '请解压到独立目录，并指定已有安装目录（其中需有 config.yaml 和 cyberstrike-ai）。' >&2; exit 1;
}
[[ ! -L "$target/config.yaml" ]] || { echo '配置使用符号链接，请按文档手动升级。' >&2; exit 1; }
command -v python3 >/dev/null
command -v systemctl >/dev/null
working_dir="$(systemctl show "$service" --property=WorkingDirectory --value)"
exec_start="$(systemctl show "$service" --property=ExecStart --value)"
[[ "$working_dir" == "$target" && "$exec_start" == *"$target/cyberstrike-ai"* ]] || {
  echo '服务启动目录或程序路径不匹配；未修改安装。请按文档手动升级。' >&2; exit 1;
}
python3 - "$target" "$exec_start" <<'PY'
from pathlib import Path
import re
import sys
target = Path(sys.argv[1])
match = re.search(r'(?:^|\s)--?config(?:=|\s+)([^\s;]+)', sys.argv[2])
if match:
    configured = Path(match.group(1).strip('\"\''))
    if not configured.is_absolute():
        configured = target / configured
    if configured.resolve() != (target / 'config.yaml').resolve():
        raise SystemExit('服务指定了另一份配置；未修改安装，请按文档手动升级。')
PY
printf '将验证源码，再升级 %s（服务 %s）。请确保页面中的任务已经结束。\n' "$target" "$service"
bash "$source_root/scripts/verify-longrun.sh"
stage="$(mktemp -d "$source_root/.longrun-stage.XXXXXX")"
"$source_root/.longrun-build/longrun-config" -input "$target/config.yaml" -output "$stage/config.yaml"
backup="$(mktemp -d "${target}-longrun-backup.XXXXXX")"
chmod 700 "$backup"
# Keep only replaced program/config/source files in the backup; do not copy user data.
python3 "$source_root/scripts/longrun-install-files.py" prepare "$source_root" "$target" "$backup" "$stage"
stopped=0
rollback() {
  local code=$?
  trap - ERR
  if [[ $stopped -eq 1 ]]; then
    echo '升级检查失败，正在恢复原程序、配置和被替换的源码。' >&2
    systemctl stop "$service" || true
    python3 "$source_root/scripts/longrun-install-files.py" rollback "$source_root" "$target" "$backup" "$stage"
    systemctl start "$service" || true
  fi
  printf '升级未完成。保留的备份：%s\n' "$backup" >&2
  exit "$code"
}
trap rollback ERR
systemctl stop "$service"
stopped=1
python3 "$source_root/scripts/longrun-install-files.py" apply "$source_root" "$target" "$backup" "$stage"
systemctl start "$service"
sleep 3
systemctl is-active --quiet "$service"
stopped=0
trap - ERR
rm -rf -- "$stage"
printf '\n升级完成。配置 task_timeout_minutes 已设为 0。请强制刷新浏览器，在发送任务前打开「持续运行」。\n备份：%s\n' "$backup"
systemctl --no-pager --full status "$service"
