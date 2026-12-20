#!/usr/bin/env bash
# Capture a private local terminal as PNG + visible tmux pane text.
# Automatic: shot_term.sh --run <prefix> [--timeout SEC] -- '<command>'
# Manual fallback: shot_term.sh <prefix>   (press F8 to capture)
set -euo pipefail
umask 077

usage() {
    printf '%s\n' '用法：'
    printf '%s\n' "  bash shot_term.sh --run shots/样例.S0 [--timeout 600] -- '<命令>'"
    printf '%s\n' '  bash shot_term.sh shots/样例.S0  （交互模式，在新终端中按 F8 截图）'
    exit 1
}

fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ $# -eq 0 ]]; then usage; fi
original_args=("$@")

base=
mode=interactive
timeout=600
while [[ $# -gt 0 ]]; do
    case $1 in
        --run)
            [[ $# -ge 2 && -n $2 ]] || usage
            mode=run
            base=$2
            shift 2
            ;;
        --timeout)
            [[ $# -ge 2 && $2 =~ ^[1-9][0-9]*$ ]] || fail '--timeout 需要正整数秒数。'
            timeout=$2
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            usage
            ;;
        *)
            [[ -z $base ]] || usage
            base=$1
            shift
            ;;
    esac
done

[[ -n $base && $base != -* && $base != */ ]] || usage
command_text=
if [[ $mode == run ]]; then
    [[ $# -eq 1 && -n $1 ]] || fail "自动模式需要在 -- 后提供一个完整命令字符串（请用单引号包裹命令）。"
    command_text=$1
    shift
else
    [[ $# -eq 0 ]] || usage
fi

if ! [[ ${DISPLAY:-} =~ ^(:|unix:)[0-9]+(\.[0-9]+)?$ ]]; then
    if [[ ${SHOT_TERM_XVFB_ACTIVE:-} != 1 ]] && command -v xvfb-run >/dev/null 2>&1; then
        export SHOT_TERM_XVFB_ACTIVE=1
        exec xvfb-run -a -s '-screen 0 1920x1080x24' bash "$0" "${original_args[@]}"
    fi
    fail '需要本地 X11 显示或 xvfb-run。未创建截图。'
fi
for cmd in tmux xterm import ps; do
    command -v "$cmd" >/dev/null || fail "缺少 $cmd，未创建截图。"
done

out=$(dirname -- "$base")
mkdir -p -- "$out"
state=$(mktemp -d)
stage=
terminal=
declare -a mux=()
cleanup() {
    if ((${#mux[@]} > 0)); then
        "${mux[@]}" kill-server 2>/dev/null || true
    fi
    if [[ -n ${terminal:-} ]]; then
        kill "$terminal" 2>/dev/null || true
    fi
    if [[ -n $stage ]]; then
        rm -rf -- "$stage"
    fi
    rm -rf -- "$state"
}
trap cleanup EXIT
stage=$(mktemp -d -- "$out/.shot.XXXXXXXX")

cat > "$state/tmux.conf" <<'CONF'
set -g status on
set -g status-interval 1
set -g destroy-unattached on
set -g history-limit 5000
set -g status-right '#H  %Y-%m-%d %H:%M:%S'
bind-key -n F8 wait-for -S snapshot
CONF

if [[ $mode == run ]]; then
    cat > "$state/run.sh" <<'RUN'
#!/usr/bin/env bash
set +e
cmd_file=$1
exit_file=$2
cmd=$(cat -- "$cmd_file")
printf '\033[1;36m$ %s\033[0m\n' "$cmd"
/bin/sh -c "$cmd"
rc=$?
printf '\n\033[1;33m[exit %s]\033[0m\n' "$rc"
printf '%s\n' "$rc" > "$exit_file.tmp" && mv -f -- "$exit_file.tmp" "$exit_file"
export PS1='报告取证$ '
exec /bin/bash --noprofile --norc -i
RUN
    chmod 700 "$state/run.sh"
    printf '%s\n' "$command_text" > "$state/cmd"
fi

# A private socket keeps the shortcut and terminal independent of existing sessions.
mux=(tmux -S "$state/mux")
geometry=${SHOT_TERM_GEOMETRY:-160x44}
if [[ $mode == run ]]; then
    xterm_title='报告取证 · 自动复现'
    tmux_new=(new-session -s report "/bin/bash '$state/run.sh' '$state/cmd' '$state/exit'")
else
    xterm_title='报告取证 · F8 保存当前画面'
    tmux_new=(new-session -s report)
fi
xterm -T "$xterm_title" \
    -fa 'DejaVu Sans Mono' -fd 'Noto Sans Mono CJK SC' -fs 16 \
    -bg '#0d1117' -fg '#e6edf3' -geometry "$geometry" \
    -e env -u TMUX -u TMUX_PANE "${mux[@]}" -f "$state/tmux.conf" "${tmux_new[@]}" &
terminal=$!
for ((i=0; i<100; i++)); do
    if "${mux[@]}" has-session -t '=report' 2>/dev/null; then break; fi
    kill -0 "$terminal" 2>/dev/null || fail '未能打开 xterm。'
    sleep 0.1
done
window=$("${mux[@]}" show-environment -g WINDOWID) || fail '无法识别取证终端。'
window=${window#WINDOWID=}
[[ $window =~ ^[0-9]+$ && $window != 0 ]] || fail '终端窗口 ID 无效。'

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
    rm -f -- "$stage/frame.png" "$stage/pane.txt" "$stage/after.txt" || return 1
    # The text must be stable on both sides of the native window capture.
    "${mux[@]}" capture-pane -p -t "$pane" > "$stage/pane.txt" || return 1
    sleep 0.25
    import -window "$window" png:- > "$stage/frame.png" || return 1
    [[ $(ready_pane) == "$pane" ]] || return 1
    "${mux[@]}" capture-pane -p -t "$pane" > "$stage/after.txt" || return 1
    cmp -s "$stage/pane.txt" "$stage/after.txt" || { echo '画面仍在变化，请稍后重试。' >&2; return 1; }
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
    printf '%s' "$file"
}

if [[ $mode == run ]]; then
    deadline=$((SECONDS + timeout))
    while [[ ! -e $state/exit ]]; do
        if ! "${mux[@]}" has-session -t '=report' 2>/dev/null || ! kill -0 "$terminal" 2>/dev/null; then
            fail '取证终端在命令完成前关闭，未创建截图。'
        fi
        if (( SECONDS >= deadline )); then
            fail "命令超过 ${timeout} 秒仍未结束，未创建截图。"
        fi
        sleep 0.2
    done
    # Let the interactive shell print its prompt before checking screen stability.
    sleep 0.4
    saved=
    for ((i=0; i<40; i++)); do
        if saved=$(snapshot 2>/dev/null); then break; fi
        saved=
        sleep 0.25
    done
    [[ -n $saved ]] || fail '命令已结束，但终端画面未稳定或提示符未返回，未创建截图。'
    rc=$(cat -- "$state/exit" 2>/dev/null || printf '?')
    printf '已保存 %s.png 和 %s.txt（命令退出码 %s）\n' "$saved" "$saved" "$rc"
    "${mux[@]}" kill-session -t '=report' 2>/dev/null || true
    wait "$terminal" 2>/dev/null || true
    terminal=
    exit 0
fi

printf '在新终端内操作。结果出现并返回提示符后按 F8 截图。用 exit 关闭。\n'
while "${mux[@]}" wait-for snapshot 2>/dev/null; do
    # The final wait may also wake up when the user exits the session.
    "${mux[@]}" has-session -t '=report' 2>/dev/null || break
    if saved=$(snapshot); then
        notice="已保存 $saved.png 和 $saved.txt"
    else
        notice='未保存，请核对终端状态后重试'
    fi
    "${mux[@]}" display-message "$notice" 2>/dev/null || break
done
wait "$terminal" 2>/dev/null || true
