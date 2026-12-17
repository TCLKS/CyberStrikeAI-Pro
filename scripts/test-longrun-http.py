#!/usr/bin/env python3
"""Local HTTP/SSE smoke test. Uses an isolated DB and a loopback model fixture.

No real model API or external testing target is used. Requires a built binary
and runtime/pi dependencies; run scripts/verify-longrun.sh to prepare both.
"""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=root / ".longrun-build/cyberstrike-ai")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--worker-path", type=Path, default=root / "runtime/pi/dist/worker.js")
    options = parser.parse_args()
    calls = []
    final_text = "本地端到端测试完成：最终结果已保存"

    class Model(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            if len(calls) == 1:
                delta, reason = {"role": "assistant", "content": "阶段性回复，任务还没有完成"}, "stop"
            else:
                delta = {"role": "assistant", "tool_calls": [{"index": 0, "id": "finish", "type": "function", "function": {"name": "finish_task", "arguments": json.dumps({"final_result": final_text}, ensure_ascii=False)}}]}
                reason = "tool_calls"
            for choice in [{"index": 0, "delta": delta, "finish_reason": None}, {"index": 0, "delta": {}, "finish_reason": reason}]:
                event = {"id": "fixture", "model": "fixture", "choices": [choice], "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}}
                self.wfile.write(("data: " + json.dumps(event, ensure_ascii=False) + "\n\n").encode())
            self.wfile.write(b"data: [DONE]\n\n")

    model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix="csai-http-smoke-") as temporary:
            work = Path(temporary)
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            config = {
                "version": "v1.8.0-longrun-test",
                "server": {"host": "127.0.0.1", "port": port, "tls_enabled": False, "tls_auto_self_sign": False},
                "database": {"path": str(work / "smoke.db")},
                "log": {"level": "info", "output": "stdout", "diagnostic_disabled": True},
                "agent": {"max_iterations": 2, "task_timeout_minutes": 600, "workspace_root_dir": str(work / "workspace")},
                "agent_runtime": {"engine": "pi", "session_dir": str(work / "sessions"), "worker_path": str(options.worker_path.resolve())},
                "openai": {"provider": "openai", "model": "fixture", "api_key": "local-fixture", "base_url": f"http://127.0.0.1:{model.server_port}/v1", "max_total_tokens": 32000, "max_completion_tokens": 1024},
                "multi_agent": {"enabled": True, "skills": {"disable": True}},
                "knowledge": {"enabled": False}, "c2": {"enabled": False},
            }
            # JSON is also valid YAML; no third-party Python dependencies.
            (work / "config.yaml").write_text(json.dumps(config))
            token = ""
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def request(path, data=None):
                headers = {"Content-Type": "application/json"}
                if token:
                    headers["Authorization"] = "Bearer " + token
                req = urllib.request.Request(f"http://127.0.0.1:{port}" + path, data=json.dumps(data).encode() if data is not None else None, headers=headers)
                return opener.open(req, timeout=30)

            with (work / "server.log").open("w") as log:
                environment = dict(os.environ, DISABLE_AUTOUPDATER="1")
                process = subprocess.Popen([str(options.binary.resolve()), "-config", str(work / "config.yaml")], cwd=root, stdout=log, stderr=subprocess.STDOUT, env=environment)
                try:
                    for _ in range(120):
                        if process.poll() is not None:
                            raise RuntimeError(f"test server exited with code {process.returncode}")
                        try:
                            with request("/") as response:
                                assert response.status == 200
                                page = response.read().decode()
                                assert 'class="header-content"' in page and 'id="chat-input"' in page
                                assert page.count('id="chat-continuous-run"') == 1
                                assert '<div id="root">' not in page, "wrong frontend was served"
                            break
                        except OSError:
                            time.sleep(0.25)
                    else:
                        raise RuntimeError("test server did not become ready")
                    password = re.search(r"Password\s+(\S+)", (work / "server.log").read_text()).group(1)
                    for asset in ('/static/js/chat.js', '/static/js/chat-continuous.js', '/static/css/design-system.css', '/api-docs'):
                        with request(asset) as response:
                            assert response.status == 200
                    with request("/api/auth/login", {"username": "admin", "password": password}) as response:
                        token = json.load(response)["token"]
                    with request("/api/agent/stream", {"message": "只进行本地模拟测试", "continuousRun": True}) as response:
                        events = [json.loads(line[6:]) for line in response.read().decode().splitlines() if line.startswith("data: {")]
                    finals = [event for event in events if event["type"] == "response"]
                    assert len(finals) == 1 and finals[0]["message"] == final_text, "final result was lost or duplicated"
                    assert finals[0]["data"]["finalized"] is True
                    assert len(calls) == 2, f"unexpected model call count: {len(calls)}"
                    assert events[-1]["type"] == "done"
                    assert any(event["type"] == "finalization_auto_continue" for event in events)
                    with request("/api/agent-loop/tasks") as response:
                        assert not json.load(response)["tasks"], "finished task still registered"
                    with sqlite3.connect(work / "smoke.db") as db:
                        assert db.execute("SELECT content FROM messages WHERE role='assistant'").fetchone()[0] == final_text
                    report = {"server_start": "pass", "http_frontend": "pass", "login": "pass", "sse_auto_continue": "pass", "model_calls": len(calls), "single_final_response": "pass", "message_persisted": "pass", "task_released": "pass", "event_types": sorted({event["type"] for event in events})}
                    if options.report:
                        options.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
                    print(json.dumps(report, ensure_ascii=False))
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    finally:
        model.shutdown()
        model.server_close()


if __name__ == "__main__":
    main()
