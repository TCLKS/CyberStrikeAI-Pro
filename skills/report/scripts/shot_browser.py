#!/usr/bin/env python3
"""Capture browser evidence as PNG + visible-page text sidecar.

Preferred backend: Python Playwright (headless Chromium, 1920x1080).
Fallback: system Chromium/Edge/Chrome headless for plain URL-only GET captures.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

VIEWPORT = {"width": 1920, "height": 1080}
MAX_TEXT_CHARS = 20000


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shot_browser.sh",
        description="自动打开浏览器页面，保存 1920x1080 PNG 截图和同次页面可见文本(.txt)。",
    )
    parser.add_argument("base", help="输出前缀，例如 shots/样例.S0.browser-1")
    parser.add_argument("--url", required=True, help="要打开的 URL")
    parser.add_argument("--cookie", action="append", default=[], metavar="NAME=VALUE", help="会话 Cookie，可重复")
    parser.add_argument("--header", action="append", default=[], metavar="NAME: VALUE", help="请求头，可重复")
    parser.add_argument("--method", default="GET", help="请求方法，默认 GET；非 GET 以表单提交触发")
    parser.add_argument("--data", default="", help="表单请求体（a=1&b=2）")
    parser.add_argument("--fill", action="append", nargs=2, default=[], metavar=("SELECTOR", "VALUE"), help="填写输入框")
    parser.add_argument("--click", action="append", default=[], metavar="SELECTOR", help="点击元素")
    parser.add_argument("--eval", action="append", default=[], metavar="JS", help="执行页面脚本，可重复")
    parser.add_argument("--wait-selector", default="", help="等待元素可见后再截图")
    parser.add_argument("--wait-ms", type=int, default=1000, help="页面稳定后截图前等待毫秒数，默认 1000")
    parser.add_argument("--timeout-ms", type=int, default=30000, help="导航与等待超时毫秒数，默认 30000")
    parser.add_argument("--wait-until", choices=("domcontentloaded", "load", "networkidle"), default="domcontentloaded")
    parser.add_argument("--full-page", action="store_true", help="截取整页（默认固定 1920x1080 视口）")
    parser.add_argument("--ignore-https-errors", action="store_true", help="忽略自签名证书错误")
    parser.add_argument("--user-agent", default="", help="自定义 User-Agent")
    args = parser.parse_args()
    if not args.base or args.base.startswith("-") or args.base.endswith("/"):
        parser.error("输出前缀无效")
    if args.timeout_ms < 1 or args.wait_ms < 0:
        parser.error("超时需为正整数，等待毫秒数不能为负")
    return args


def parse_headers(items: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in items:
        if ":" not in raw:
            raise ValueError(f"--header 需要 'Name: Value' 格式：{raw}")
        name, value = raw.split(":", 1)
        if not name.strip():
            raise ValueError(f"--header 名称不能为空：{raw}")
        headers[name.strip()] = value.strip()
    return headers


def parse_cookies(items: list[str]) -> list[tuple[str, str]]:
    cookies: list[tuple[str, str]] = []
    for raw in items:
        if "=" not in raw:
            raise ValueError(f"--cookie 需要 NAME=VALUE 格式：{raw}")
        name, value = raw.split("=", 1)
        if not name:
            raise ValueError(f"--cookie 名称不能为空：{raw}")
        cookies.append((name, value))
    return cookies


def collision_base(base: Path) -> Path:
    candidate = base
    n = 1
    while any(Path(str(candidate) + ext).exists() or Path(str(candidate) + ext).is_symlink() for ext in (".png", ".txt")):
        n += 1
        candidate = Path(f"{base}.{n}")
    return candidate


def commit_pair(base: Path, png: bytes, text: str) -> Path:
    out_dir = base.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".shot_browser.", dir=out_dir))
    try:
        staged_png = stage / "frame.png"
        staged_txt = stage / "page.txt"
        staged_png.write_bytes(png)
        staged_txt.write_text(text, encoding="utf-8", newline="\n")
        final = collision_base(base)
        os.link(staged_png, Path(str(final) + ".png"))
        try:
            os.link(staged_txt, Path(str(final) + ".txt"))
        except BaseException:
            Path(str(final) + ".png").unlink(missing_ok=True)
            raise
        return final
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def truncate(text: str) -> str:
    text = text.replace("\r\n", "\n").strip()
    if len(text) > MAX_TEXT_CHARS:
        return text[:MAX_TEXT_CHARS] + f"\n[页面文本超过 {MAX_TEXT_CHARS} 字，已截断]"
    return text


def sidecar_text(
    *,
    backend: str,
    requested_url: str,
    final_url: str,
    method: str,
    status: str,
    title: str,
    dialogs: list[tuple[str, str]],
    actions: list[str],
    visible_text: str,
    extra: list[str] | None = None,
) -> str:
    now = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    lines = [
        f"截取时间: {now}",
        f"采集方式: {backend}",
        f"视口: {VIEWPORT['width']}x{VIEWPORT['height']}",
        f"请求URL: {requested_url}",
        f"最终URL: {final_url}",
        f"请求方法: {method}",
        f"HTTP状态: {status}",
        f"页面标题: {title}",
    ]
    if extra:
        lines.extend(extra)
    if actions:
        lines.append("页面操作:")
        lines.extend(f"  {item}" for item in actions)
    if dialogs:
        lines.append("JavaScript 弹窗:")
        lines.extend(f"  [{kind}] {message}" for kind, message in dialogs)
    lines.append("页面可见文本:")
    lines.append(truncate(visible_text) or "[空]")
    return "\n".join(lines) + "\n"


def capture_playwright(args: argparse.Namespace, headers: dict[str, str], cookies: list[tuple[str, str]]) -> tuple[bytes, str, Path]:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright

    requested_url = args.url
    method = args.method.upper()
    actions: list[str] = []
    dialogs: list[tuple[str, str]] = []
    responses: list[tuple[int, str]] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
        try:
            context_kwargs: dict = {
                "viewport": VIEWPORT,
                "device_scale_factor": 1,
                "ignore_https_errors": args.ignore_https_errors,
            }
            if args.user_agent:
                context_kwargs["user_agent"] = args.user_agent
            if headers:
                context_kwargs["extra_http_headers"] = headers
            context = browser.new_context(**context_kwargs)
            if cookies:
                parsed = urllib.parse.urlsplit(requested_url)
                origin = f"{parsed.scheme}://{parsed.netloc}"
                context.add_cookies([{"name": k, "value": v, "url": origin} for k, v in cookies])
                actions.append("设置 Cookie: " + ", ".join(k for k, _ in cookies))
            if headers:
                actions.append("请求头: " + ", ".join(headers.keys()))

            page = context.new_page()
            page.set_default_timeout(args.timeout_ms)

            def on_dialog(dialog) -> None:
                dialogs.append((dialog.type, dialog.message))
                try:
                    dialog.accept()
                except Exception:
                    pass

            def on_response(resp) -> None:
                try:
                    if resp.request.is_navigation_request() and resp.frame == page.main_frame:
                        responses.append((resp.status, resp.url))
                except Exception:
                    pass

            page.on("dialog", on_dialog)
            page.on("response", on_response)

            if method == "GET" and not args.data:
                page.goto(requested_url, wait_until=args.wait_until, timeout=args.timeout_ms)
            else:
                pairs = urllib.parse.parse_qsl(args.data, keep_blank_values=True)
                fields = "\n".join(
                    f'<input type="hidden" name="{escape_html(k)}" value="{escape_html(v)}">' for k, v in pairs
                )
                form_target = escape_html(requested_url)
                html = (
                    '<!doctype html><meta charset="utf-8"><body>'
                    f'<form id="f" method="{escape_html(method)}" action="{form_target}">{fields}</form>'
                    "</body>"
                )
                page.set_content(html, wait_until="domcontentloaded")
                try:
                    with page.expect_navigation(wait_until=args.wait_until, timeout=args.timeout_ms):
                        page.evaluate("document.getElementById('f').submit()")
                except PlaywrightTimeoutError:
                    pass
                actions.append(f"以 {method} 表单提交 {len(pairs)} 个字段")

            for selector, value in args.fill:
                page.fill(selector, value, timeout=args.timeout_ms)
                actions.append(f"填写 {selector} = {value}")
            for selector in args.click:
                page.click(selector, timeout=args.timeout_ms)
                actions.append(f"点击 {selector}")
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=args.timeout_ms)
                except PlaywrightTimeoutError:
                    pass
            for script in args.eval:
                result = page.evaluate(script)
                actions.append(f"执行脚本: {script}" + (f" => {result}" if result is not None else ""))
            if args.wait_selector:
                page.wait_for_selector(args.wait_selector, state="visible", timeout=args.timeout_ms)
                actions.append(f"等待元素可见: {args.wait_selector}")
            if args.wait_ms:
                page.wait_for_timeout(args.wait_ms)

            png = page.screenshot(type="png", full_page=args.full_page)
            final_url = page.url
            title = page.title()
            try:
                visible = page.inner_text("body")
            except PlaywrightError:
                visible = ""
            context.close()
        finally:
            browser.close()

    status = str(responses[-1][0]) if responses else "未捕获（可能未发生导航）"
    if responses and responses[-1][1] != final_url and final_url not in ("about:blank", requested_url):
        status += f"（最后导航: {responses[-1][1]}）"
    text = sidecar_text(
        backend="Playwright Chromium（无头）",
        requested_url=requested_url,
        final_url=final_url,
        method=method,
        status=status,
        title=title,
        dialogs=dialogs,
        actions=actions,
        visible_text=visible,
    )
    return png, text, collision_base(Path(args.base))


def escape_html(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def find_system_browser() -> str | None:
    candidates = [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "microsoft-edge",
        "microsoft-edge-stable",
        "msedge",
    ]
    for name in candidates:
        path = shutil.which(name)
        if path:
            return path
    windows_paths = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for path in windows_paths:
        if Path(path).is_file():
            return path
    return None


def capture_playwright_cli(args: argparse.Namespace) -> tuple[bytes, str, Path]:
    cli = shutil.which("playwright") or shutil.which("playwright.cmd")
    if not cli:
        raise RuntimeError("未找到 playwright CLI")
    with tempfile.TemporaryDirectory(prefix="shot_browser_cli.") as tmp:
        shot = Path(tmp) / "frame.png"
        cmd = [
            cli,
            "screenshot",
            f"--viewport-size={VIEWPORT['width']},{VIEWPORT['height']}",
            f"--wait-for-timeout={args.wait_ms}",
            f"--timeout={args.timeout_ms}",
        ]
        if args.full_page:
            cmd.append("--full-page")
        if args.ignore_https_errors:
            cmd.append("--ignore-https-errors")
        if args.user_agent:
            cmd.append(f"--user-agent={args.user_agent}")
        cmd.extend([args.url, str(shot)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(30, args.timeout_ms // 1000 + 20))
        if proc.returncode != 0 or not shot.is_file() or shot.stat().st_size == 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            hint = detail[-1] if detail else f"退出码 {proc.returncode}"
            raise RuntimeError(f"Playwright CLI 截图失败：{hint}")
        png = shot.read_bytes()
    text = sidecar_text(
        backend="Playwright CLI 无头截图（纯 URL GET，未提取页面文本和弹窗）",
        requested_url=args.url,
        final_url=args.url,
        method="GET",
        status="未提供",
        title="未提供",
        dialogs=[],
        actions=[],
        visible_text="",
    )
    return png, text, collision_base(Path(args.base))


def capture_system_browser(args: argparse.Namespace) -> tuple[bytes, str, Path]:
    browser = find_system_browser()
    if not browser:
        raise RuntimeError(
            "未找到 Playwright 或系统 Chromium/Chrome/Edge。请安装 Python Playwright"
            "（pip install playwright && playwright install chromium）或在运行时配置浏览器。"
        )
    with tempfile.TemporaryDirectory(prefix="shot_browser_fallback.") as tmp:
        shot = Path(tmp) / "frame.png"
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            f"--window-size={VIEWPORT['width']},{VIEWPORT['height']}",
            "--virtual-time-budget=5000",
            f"--screenshot={shot}",
        ]
        if args.ignore_https_errors:
            cmd.append("--ignore-certificate-errors")
        if args.user_agent:
            cmd.append(f"--user-agent={args.user_agent}")
        cmd.append(args.url)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(30, args.timeout_ms // 1000 + 20))
        if proc.returncode != 0 or not shot.is_file() or shot.stat().st_size == 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            hint = detail[-1] if detail else f"退出码 {proc.returncode}"
            raise RuntimeError(f"系统浏览器无头截图失败：{hint}")
        png = shot.read_bytes()
    text = sidecar_text(
        backend=f"系统浏览器无头（{Path(browser).name}，仅支持纯 URL GET，无法提取页面文本）",
        requested_url=args.url,
        final_url=args.url,
        method="GET",
        status="未提供",
        title="未提供",
        dialogs=[],
        actions=[],
        visible_text="",
    )
    return png, text, collision_base(Path(args.base))


def main() -> int:
    args = parse_args()
    try:
        headers = parse_headers(args.header)
        cookies = parse_cookies(args.cookie)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    requires_actions = bool(
        args.method.upper() != "GET"
        or args.data
        or cookies
        or headers
        or args.fill
        or args.click
        or args.eval
        or args.wait_selector
    )
    try:
        try:
            png, text, _ = capture_playwright(args, headers, cookies)
        except Exception as first_exc:
            if requires_actions:
                if isinstance(first_exc, ImportError):
                    raise RuntimeError(
                        "当前 Python 未安装 Playwright，而本次截图需要 Cookie/请求头/表单/页面操作。"
                        "请安装：pip install playwright && playwright install chromium"
                    )
                raise RuntimeError(f"Playwright 截图失败：{first_exc}")
            fallback_errors = [f"Playwright：{first_exc}"]
            for fallback in (capture_playwright_cli, capture_system_browser):
                try:
                    png, text, _ = fallback(args)
                    break
                except Exception as exc:
                    fallback_errors.append(str(exc))
            else:
                raise RuntimeError("；".join(fallback_errors))
        base = Path(args.base)
        final = commit_pair(base, png, text)
        print(f"已保存 {final}.png 和 {final}.txt")
        return 0
    except Exception as exc:
        print(f"浏览器取证失败，未创建截图：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
