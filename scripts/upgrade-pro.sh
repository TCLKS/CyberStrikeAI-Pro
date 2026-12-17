#!/usr/bin/env bash
set -Eeuo pipefail

install=/root/CyberStrikeAI
repo=https://github.com/TCLKS/CyberStrikeAI-Pro.git
[[ $EUID -eq 0 ]] || { echo '请在 root 终端执行。'; exit 1; }
[[ -d "$install/.git" && -f "$install/config.yaml" ]] || {
  echo '安装目录不匹配，未修改系统。'; exit 1;
}
work=$(mktemp -d /root/CyberStrikeAI-Pro-upgrade.XXXXXX)
chmod 700 "$work"
trap 'echo "操作中止，请保留终端输出；工作与备份目录：$work" >&2' ERR
export GOMAXPROCS=2
export GOFLAGS="${GOFLAGS:-} -p=2"

git clone --depth 1 --branch main "$repo" "$work/source"
[[ -f "$work/source/web/templates/index.html" && -f "$work/source/web/static/js/chat-continuous.js" ]] || {
  echo 'GitHub 上还没有原版 UI 修正版。请先上传这次的完整修正版源码；本机未修改。' >&2
  exit 1
}
# This performs verification, configuration migration, backup, build and restart.
bash "$work/source/scripts/install-longrun.sh" "$install" cyberstrikeai.service

# Preserve the entire previous Git metadata and current affected files before
# aligning the source tree. Mutable application data is excluded from restore.
mkdir "$work/git-backup"
cp -a "$install/.git" "$work/git-backup/git"
git -C "$install" diff --binary HEAD > "$work/git-backup/local-changes.patch"
python3 - "$install" "$work/source" "$work/git-backup/files.list" <<'PY'
import os
import subprocess
import sys
from pathlib import Path
target = Path(sys.argv[1])
names = set()
for directory in sys.argv[1:3]:
    names.update(subprocess.check_output(['git', '-C', directory, 'ls-files', '-z']).split(b'\0'))
with open(sys.argv[3], 'wb') as output:
    for name in sorted(names - {b''}):
        path = target / os.fsdecode(name)
        if path.is_file() or path.is_symlink():
            output.write(name + b'\0')
PY
tar -C "$install" -cpf "$work/git-backup/source-before-align.tar" \
  --null --verbatim-files-from -T "$work/git-backup/files.list"

git -C "$install" fetch --no-tags "$work/source" refs/heads/main
new_head=$(git -C "$install" rev-parse FETCH_HEAD)
git -C "$install" branch "before-pro-$(date +%Y%m%d-%H%M%S)" HEAD

keep=(config.yaml config.yml config.local.yaml .env '.env.*'
      data tmp outputs reports chat_uploads log logs bundles venv .venv
      roles skills tools agents knowledge_base .upgrade-backup '.update*'
      cyberstrike-ai cyberstrike-ai.prev runtime/pi/.builds runtime/pi/dist
      .longrun-build '**/node_modules/**')
spec=(.)
for path in "${keep[@]}"; do spec+=(":(exclude)$path"); done
git -C "$install" restore --source="$new_head" --worktree -- "${spec[@]}"
# Mixed reset changes Git's baseline and index without deleting working data.
git -C "$install" reset --mixed "$new_head"
if git -C "$install" remote get-url origin >/dev/null 2>&1; then
  git -C "$install" remote set-url origin "$repo"
else
  git -C "$install" remote add origin "$repo"
fi
git -C "$install" update-ref refs/remotes/origin/main "$new_head"
if ! git -C "$install" symbolic-ref -q HEAD >/dev/null; then
  if git -C "$install" show-ref --verify --quiet refs/heads/main; then
    git -C "$install" branch "before-pro-main-$(date +%Y%m%d-%H%M%S)" main
  fi
  git -C "$install" switch -C main "$new_head"
fi
git -C "$install" branch --set-upstream-to=origin/main
git -C "$install" diff --quiet HEAD -- "${spec[@]}"
systemctl is-active --quiet cyberstrikeai.service
printf '\n升级及 Git 历史对齐完成。当前提交：%s\n备份目录：%s\n' "$new_head" "$work"
echo '请 Ctrl+F5 刷新页面，再点击「检查更新」，并在对话页开启「持续运行」。'
