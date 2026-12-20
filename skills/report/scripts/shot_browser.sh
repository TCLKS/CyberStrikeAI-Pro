#!/usr/bin/env bash
# Automatic browser evidence capture: PNG screenshot + text sidecar.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)

py=
if [[ -n ${SHOT_BROWSER_PYTHON:-} ]]; then
    if "$SHOT_BROWSER_PYTHON" -c 'import sys' >/dev/null 2>&1; then
        py=$SHOT_BROWSER_PYTHON
    else
        printf 'SHOT_BROWSER_PYTHON 无法运行：%s\n' "$SHOT_BROWSER_PYTHON" >&2
        exit 1
    fi
else
    repo_root=$(cd -- "$here/../../.." && pwd)
    for candidate in \
        "$repo_root/venv/bin/python" \
        "$repo_root/.venv/bin/python" \
        "python3" \
        "python"; do
        if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys' >/dev/null 2>&1; then
            py=$candidate
            break
        fi
    done
fi
if [[ -z $py ]]; then
    printf '%s\n' '缺少可用的 python3，未创建浏览器截图。可设置 SHOT_BROWSER_PYTHON 指向带 Playwright 的解释器。' >&2
    exit 1
fi

exec "$py" "$here/shot_browser.py" "$@"
