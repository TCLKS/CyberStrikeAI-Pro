#!/usr/bin/env bash
# Open a private local terminal. F8 captures this window and its visible tmux pane.
set -euo pipefail
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ $# != 1 || -z $1 || $1 == -* || $1 == */ ]]; then
    fail '用法：bash shot_term.sh shots/样例.S0  （在新终端中按 F8 截图）'
fi
[[ ${DISPLAY:-} =~ ^(:|unix:)[0-9]+(\.[0-9]+)?$ ]] || fail '需要本地 X11 显示。未创建截图。'
for cmd in tmux xterm import ps; do
    command -v "$cmd" >/dev/null || fail "缺少 $cmd，未创建截图。"
done

base=$1
out=$(dirname -- "$base")
mkdir -p -- "$out"
state=$(mktemp -d)
stage=
cleanup() {
    if [[ -n $stage ]]; then
        rm -f -- "$stage/frame.png" "$stage/pane.txt" "$stage/after.txt"
        rmdir -- "$stage" 2>/dev/null || true
    fi
    rm -f -- "$state/tmux.conf"
    if [[ -S $state/mux ]] && ! tmux -S "$state/mux" has-session 2>/dev/null; then
        rm -f -- "$state/mux"
    fi
    rmdir -- "$state" 2>/dev/null || true
}
trap cleanup EXIT
stage=$(mktemp -d -- "$out/.shot.XXXXXXXX")

cat > "$state/tmux.conf" <<'CONF'
set -g status on
set -g status-interval 1
set -g destroy-unattached on
set -g status-right '#H  %Y-%m-%d %H:%M:%S'
bind-key -n F8 wait-for -S snapshot
CONF

# A private socket keeps the shortcut and terminal independent of existing sessions.
mux=(tmux -S "$state/mux")
xterm -T '报告取证 · F8 保存当前画面' \
    -fa 'DejaVu Sans Mono' -fd 'Noto Sans Mono CJK SC' -fs 16 \
    -bg '#0d1117' -fg '#e6edf3' -geometry 96x24 \
    -e env -u TMUX -u TMUX_PANE "${mux[@]}" -f "$state/tmux.conf" new-session -s report &
terminal=$!
for ((i=0; i<100; i++)); do
    if "${mux[@]}" has-session -t '=report' 2>/dev/null; then break; fi
    kill -0 "$terminal" 2>/dev/null || fail '未能打开 xterm。'
    sleep 0.1
done
window=$("${mux[@]}" show-environment -g WINDOWID) || fail '无法识别取证终端。'
window=${window#WINDOWID=}
[[ $window =~ ^[0-9]+$ && $window != 0 ]] || fail '终端窗口 ID 无效。'
printf '在新终端内操作。结果出现并返回提示符后按 F8 截图。用 exit 关闭。\n'

ready_pane() {
    local pane pid flags fg
    read -r pane pid flags < <("${mux[@]}" display-message -p \
        '#{pane_id} #{pane_pid} #{session_attached}:#{session_windows}:#{window_panes}:#{pane_in_mode}:#{alternate_on}') || return 1
    [[ $flags == 1:1:1:0:0 ]] || { echo '请保留单个终端窗格并退出滚动或全屏程序。' >&2; return 1; }
    fg=$(ps -o tpgid= -p "$pid") || return 1
    [[ ${fg// /} == "$pid" ]] || { echo '前台程序仍在运行，请等提示符返回。' >&2; return 1; }
    printf '%s' "$pane"
}

snapshot() {
    local pane file
    pane=$(ready_pane) || return 1
    rm -f -- "$stage/frame.png" "$stage/pane.txt" || return 1
    # The text must be stable on both sides of the native window capture.
    "${mux[@]}" capture-pane -p -t "$pane" > "$stage/pane.txt" || return 1
    sleep 0.25
    import -window "$window" png:- > "$stage/frame.png" || return 1
    [[ $(ready_pane) == "$pane" ]] || return 1
    "${mux[@]}" capture-pane -p -t "$pane" > "$stage/after.txt" || return 1
    cmp -s "$stage/pane.txt" "$stage/after.txt" || { echo '画面仍在变化，请稍后重试。'; return 1; }
    [[ -s $stage/frame.png ]] && grep -q '[^[:space:]]' "$stage/pane.txt" || return 1

    file=$base
    local n=1
    while [[ -e $file.png || -e $file.txt || -L $file.png || -L $file.txt ]]; do
        ((++n))
        file=$base.$n
    done
    ln -T -- "$stage/frame.png" "$file.png" || return 1
    if ! ln -T -- "$stage/pane.txt" "$file.txt"; then
        [[ $stage/frame.png -ef $file.png ]] && rm -f -- "$file.png"
        return 1
    fi
    # Unlink staging names so the next shot can never truncate the previous pair.
    rm -f -- "$stage/frame.png" "$stage/pane.txt" || return 1
    printf '已保存 %s.png 和 %s.txt\n' "$file" "$file"
}
while "${mux[@]}" wait-for snapshot 2>/dev/null; do
    # The final wait may also wake up when the user exits the session.
    "${mux[@]}" has-session -t '=report' 2>/dev/null || break
    if snapshot; then
        notice='已保存 PNG 和 TXT'
    else
        notice='未保存，请核对终端状态后重试'
    fi
    "${mux[@]}" display-message "$notice" 2>/dev/null || break
done
wait "$terminal"
