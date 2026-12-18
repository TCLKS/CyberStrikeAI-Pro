# HANDOFF: aimy-tools 独立 MCP（续接记录）

最后更新：2026-12-19
当前工作树：`F:\GitHub\CyberStrikeAI-Pro\.claude\worktrees\serene-sanderson-1b0e68`
分支：`claude/serene-sanderson-1b0e68`（基线 `e58fdb8`，PR #3 已合并）

## 来源与原始任务

- 原任务来自桌面版历史会话链：`local_88d02c33` → `local_cac54978` → `local_c4693008` → `local_052f72f5`，最后因超过 262,144 tokens 上下文限制中断。
- 原始用户要求：把 aimy-skill 的所有工具等能力合并为项目内独立 MCP（类似自带 amass/exec），安装本机 Go 工具链调试测试，上传前做安全审计。
- 安全约束（持续有效）：**上传/提交前必须审计新改动是否会给本程序引入安全漏洞。**
- 上游只读参考：`C:\Users\DELL\AppData\Local\Temp\csai-research\aimy-full\aimy-skill-main`，MIT，commit `78bbb84a848cad882c619c0b10d0b9b113db91e2`；未执行上游 Python。
- 本机 Go：1.27.5，`/c/Users/DELL/sdk/go1.27.5/go/bin/go`（已在 PATH）。

## 架构决策

- `mcp-servers/aimy-tools/` 为纯 Go stdio MCP，不依赖 Python，不加载或执行上游脚本。
- 112 个工具与上游清单对齐：98 个常规工具 + `kali` 容器 + 14 个 `kali-*` 嵌套命令。
- Kali 外部命令默认关闭，需 `AIMY_TOOLS_ENABLE_KALI=1`（或 true/yes/on）；`kali-exec` 任意命令还需 `AIMY_TOOLS_ENABLE_KALI_EXEC=1`。
- 文件访问限制在 `AIMY_TOOLS_FILE_ROOT`（默认进程 cwd），拒绝目录穿越与符号链接逃逸。
- 传输限制：256 KiB 帧、嵌套深度 16、输出 2 MiB；严格 JSON 参数（禁止额外字段、重复键、尾随数据）。
- 沿用 `aimy-review` 的 Go MCP SDK、超时和测试风格。

## 已完成文件

实现（位于 `mcp-servers/aimy-tools/`，目前未跟踪）：

- `main.go`：stdio JSON-RPC 帧与参数校验、工具注册表、`newServer`/`main`。
- `engine.go`、`http.go`：扫描引擎、HTTP 会话、超时/限速、重定向策略、会话存储（64 个/TTL 24h）。
- `recon.go`、`sqli.go`、`xss.go`、`injection.go`、`auth.go`、`logic.go`、`points.go`、`waf.go`、`weapon.go`、`data.go`、`miscweb.go`、`jwt.go`、`netaux.go`、`orchestration.go`：全部常规扫描、利用、编排与辅助工具。
- `utility.go`：Kali 门控与 14 个 Kali handler、`code-audit`、`binary-scan`、`mobile-scan`、`doctor`/`list`/`manifest`。
- 资产：`LICENSE.aimy-skill.txt`、`data/cms_vulns.json`、`payload_seeds/*.yml`、`wordlists/*.txt`。
- `tools_test.go`：协议、注册表、MCP 会话、路径安全、扫描夹具、HTTP 扫描与编排、逻辑工具、辅助函数、Kali 门控、清单等测试。
- `README.md`：安装、MCP 配置、环境变量、工具分组与安全边界。

其他新增/修改：

- `.github/workflows/aimy-tools.yml`：Linux/Windows vet、test、race（Linux）、build，固定 Action SHA，最小权限。
- 文档链接更新：`mcp-servers/README.md`、`mcp-servers/README_CN.md`、`docs/zh-CN/mcp-federation.md`、`docs/zh-CN/README.md`、根 `README.md`、`docs/third-party/aimy-skill/README.md`。

## 验证结果（本机 Windows）

在 worktree 根目录执行并通过（已先运行 `gofmt -w mcp-servers/aimy-tools/*.go`）：

```sh
go vet -mod=readonly ./mcp-servers/aimy-tools/...
go test -mod=readonly -count=1 ./mcp-servers/aimy-tools/...   # ok，约 2.1s
go build -mod=readonly -trimpath ./mcp-servers/aimy-tools/...  # ALL_OK
```

- Windows 无 gcc，`go test -race` 无法本地运行；由 CI 的 Linux job 覆盖。
- 未在真实 Kali 环境运行外部 Kali 命令（仅测试 gating 与 `kali-exec` 的 `echo aimy-ok`）；多数扫描器用 httptest 夹具验证。
- 测试覆盖点包括：`TestOrchestrationHTTP`（quickscan/autohunt）、`TestLogicToolsHTTP`（bizlogic、bizlogic-v2、race、workflow-trace、deviation、constraint、verify、chain-sqli-lfi、chain-ssrf-lfi）。

## 安全审计（上传前）

已完成人工审计并修复：

1. **Kali 参数选项注入**：收紧正则，禁止 `target`、`param`、`dbms`、`wordlist`、`extensions`、`module`、`user` 等参数以 `-` 开头（原可向外部工具注入选项）。
2. **抓包接口选项注入**：`capture_iface` 禁止以 `-` 开头。
3. **移动端归档内存/解压**：`mobile-scan` 增加 512 MiB 文件上限；归档内读取仍限制 2 MiB/条目、最多 50,000 条目。
4. 路径约束：`readSafeFile`/`writeSafeFile` 经 `resolveSafePath` 解析符号链接并检查 root；目录遍历读取使用 `readSafeFile`，符号链接逃逸会被跳过/拒绝。
5. 代理捕获：仅绑定回环地址、默认 15s/最长 120s、最多 500 条；URL userinfo、敏感 query/header/body 字段脱敏；只转发非 hop-by-hop 头。
6. Kali 外部执行：默认禁用；`runKaliCommand` 直接传 argv 不经 shell，超时 5–300s，stdout/stderr 有界；`kali-exec` 明确作为高风险入口并需双重开关。
7. `capture` 过滤表达式正则禁止 shell 元字符且直接 exec；AWS CLI 环境变量值由受限字符集正则提取。
8. 审计中确认 `proxyForwardPlain` 限制请求/响应体 1 MiB/2 MiB；HTTP 客户端限制超时、重定向次数与 scheme。CONNECT 隧道为回环本地代理用途，隧道随客户端关闭结束。

审计后已重新通过 gofmt、vet、全量测试与 build。

## 待办/注意

- 尚未 `git add` / `git commit` / 推送或创建 PR；`mcp-servers/aimy-tools/`、`.github/workflows/aimy-tools.yml` 与 worktree 根目录的本地编译产物 `aimy-tools.exe` 仍为未跟踪文件。提交前应排除或删除 `aimy-tools.exe`。
- 修改的文档文件均为未提交状态，请与实现一并审查后提交。
- 用户原要求“上传前做安全审计”已完成人工审计；若团队流程要求独立 `/security-review`，可在暂存后执行。
