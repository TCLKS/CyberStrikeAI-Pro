# aimy-tools 独立 MCP

这个独立服务用 Go 复刻 aimy-skill 的命令能力，通过标准输入输出提供 MCP 工具，不依赖 Python、不加载上游脚本。上游来源固定为 [Prohao42/aimy-skill](https://github.com/Prohao42/aimy-skill) 提交 `78bbb84a848cad882c619c0b10d0b9b113db91e2`，许可与归属见 [LICENSE.aimy-skill.txt](LICENSE.aimy-skill.txt)。

工具数量与上游清单对齐：98 个常规命令，加上 `kali` 容器和 14 个 `kali-*` 嵌套命令，共 112 个 MCP 工具。`manifest` 可输出机器可读清单。

## 安装

在仓库根目录使用项目 Go 工具链（`go.mod` 为 Go 1.25+）。Linux 示例使用仅管理员可修改的安装目录：

```sh
go test -mod=readonly -count=1 ./mcp-servers/aimy-tools/...
go build -mod=readonly -trimpath -o ./aimy-tools ./mcp-servers/aimy-tools
```

Windows 使用 `go build -mod=readonly -trimpath -o aimy-tools.exe ./mcp-servers/aimy-tools`。不要把编译产物放进技能目录；更新源码后重新编译。

## MCP 配置

在 Web 的 **MCP 管理 → 添加外部 MCP** 中按下列格式填写。替换为实际绝对路径；名称可自定，示例使用 `aimy-tools`。先以禁用状态保存，由管理员核对路径、权限和用途后启动。

```json
{
  "aimy-tools": {
    "type": "stdio",
    "command": "/opt/cyberstrike/bin/aimy-tools",
    "args": [],
    "env": {
      "AIMY_TOOLS_FILE_ROOT": "/opt/cyberstrike/aimy-work",
      "AIMY_TOOLS_ENABLE_KALI": "0"
    },
    "disabled": true
  }
}
```

Windows 路径可写作 `C:/CyberStrike/bin/aimy-tools.exe`。客户端支持 `env` 时按上例传入；不支持时可在启动服务的环境中设置。服务无需开放端口或密钥，不读取环境变量外的凭证。

### 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AIMY_TOOLS_FILE_ROOT` | 进程当前目录 | 文件读取、报告写入的根目录。相对路径与 `..` 不得逃出该目录，符号链接会解析后校验。 |
| `AIMY_TOOLS_ENABLE_KALI` | 关闭 | 设为 `1`、`true`、`yes` 或 `on` 时允许运行 14 个 `kali-*` 外部命令。 |
| `AIMY_TOOLS_ENABLE_KALI_EXEC` | 关闭 | 仅在 `AIMY_TOOLS_ENABLE_KALI` 也开启时生效，允许 `kali-exec` 执行任意 shell 命令。默认建议保持关闭。 |
| `AIMY_OOB_DOMAIN` | 空 | `sqli-oob` 等 OOB 检测使用的回连域名。 |
| `AIMY_OOB_CALLBACK_URL` | 空 | OOB 检测上报/轮询回调地址。 |

## 工具分组

- 常规工具（98）：
  - **编排与报告**：`recon`、`batch-recon`、`quickscan`、`deepscan`、`autohunt`、`auto`。
  - **Web 侦察与信息收集**：`portscan`、`dirfuzz`、`crawl`、`param-mine`、`api-surface`、`cms-fingerprint`、`cloud-pwn`、`leak-scan`、`web-cache`、`fuzz`、`fuzz-engine`、`payload-mutate`、`wordgen`。
  - **注入与漏洞检测**：`sqlcheck`、`sqli-blind`、`sqli-oob`、`sqli-rce`、`sqli-second-order`、`sqli-weaponize`、`xsscheck`、`xss-validate`、`xss-store`、`xss-verify`、`dom-xss`、`cmdi`、`ssti`、`ssti-store`、`ssrf`、`ssrf-pwn`、`ssrf-lateral`、`nosqli`、`lfi`、`xxe`、`deser`、`deser-weaponize`、`proto-pollution`、`graphql`、`graphql-abuse`、`crlf-injection`、`hpp`、`smuggle`、`smuggler`。
  - **认证与访问控制**：`auth-bypass`、`auth-cookie-tamper`、`auth-default-creds`、`auth-header-injection`、`auth-mass-assignment`、`auth-method-bypass`、`jwt`、`jwt-attack`、`jwt-exploit`、`saml-sso`、`cors`、`csrf`、`clickjacking`、`open-redirect`、`idor`、`weakpass`、`login`、`unauth`、`file-upload`、`upload-shell`、`webshell`、`poja`。
  - **业务逻辑与竞态**：`bizlogic`、`bizlogic-v2`、`race`、`race-profile`、`workflow`、`workflow-trace`、`deviation`、`constraint`、`verify`、`chain`、`chain-sqli-lfi`、`chain-sqli-auth`、`chain-ssrf-lfi`、`pointscan`、`surface-matrix`。
  - **WAF、武器化与辅助**：`waf`、`waf-heavy`、`reverse-shell`、`proxy`、`capture`、`domain`、`doctor`、`list`、`manifest`、`code-audit`、`binary-scan`、`mobile-scan`。
- Kali 外部命令（14）：`kali-sqlmap`、`kali-nmap`、`kali-ffuf`、`kali-gobuster`、`kali-nuclei`、`kali-nikto`、`kali-hydra`、`kali-whatweb`、`kali-wpscan`、`kali-msfconsole`、`kali-autoexploit`、`kali-connect`、`kali-list-tools`、`kali-exec`，以及按 `subcommand` 分发的 `kali` 容器。

`list` 返回每个工具的一句话说明；`manifest` 返回 `schema_version`、`project`、排序后的 `commands` 与 `nested_commands`，便于核对清单。

## 安全边界

- **Kali 门控**：未设置 `AIMY_TOOLS_ENABLE_KALI` 时，所有 `kali-*` 返回 `disabled: true`，不会查找或执行外部程序。`kali-exec` 还需要单独的 `AIMY_TOOLS_ENABLE_KALI_EXEC`。开启后仅按白名单参数校验构造 `argv`，设置超时并限制输出大小；`kali-exec` 是明确的高风险入口。
- **文件范围**：`code-audit`、`binary-scan`、`mobile-scan` 以及报告写入限定在 `AIMY_TOOLS_FILE_ROOT` 内，拒绝目录穿越、符号链接逃逸和超大文件；扫描跳过 `node_modules`、`vendor`、`.git`、`__pycache__`。
- **传输与参数**：JSON-RPC 帧上限 256 KiB、嵌套深度上限 16、工具输出上限 2 MiB；参数模式严格校验，拒绝额外字段、重复键和尾随数据。错误信息不回显完整输入。
- **网络行为**：除 `proxy`、`capture`、`doctor`、`list`、`manifest` 及本地扫描/生成工具外，多数工具会向目标发起 HTTP 请求（MCP 标注 `openWorld`），请求超时 0.5–30 秒、可选 TLS 校验开关和限速；会话存储上限 64 个、TTL 24 小时。请只对已授权目标使用。
- **代理捕获**：`proxy` 只绑定回环地址（`127.0.0.1`/`localhost`/`::1`），单次最长运行 120 秒（默认 15 秒）、最多保留 500 条记录，并对 query、Cookie、Authorization、表单/JSON 中的口令、令牌和 URL 用户信息脱敏。`capture` 的 tcpdump/tshark 模式依赖本机已安装对应工具。
- **OOB**：仅在配置 `AIMY_OOB_DOMAIN` / `AIMY_OOB_CALLBACK_URL` 时产生外部回连；未配置时不会伪造成功回调。

## 测试与校验

```sh
go vet -mod=readonly ./mcp-servers/aimy-tools/...
go test -mod=readonly -count=1 ./mcp-servers/aimy-tools/...
go test -mod=readonly -race -count=1 ./mcp-servers/aimy-tools/...   # Linux，需 cgo
go build -mod=readonly -trimpath ./mcp-servers/aimy-tools/...
```

测试覆盖协议帧限制、工具注册表与参数模式、MCP 会话、安全路径、代码/二进制/移动端扫描夹具、HTTP 扫描器与编排、辅助函数、Kali 门控和清单排序。未安装 Go 工具链的机器可先安装项目兼容版本。CI 配置见 `.github/workflows/aimy-tools.yml`。
