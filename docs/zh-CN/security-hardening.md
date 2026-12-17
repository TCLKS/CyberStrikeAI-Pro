# 安全加固指南

[English](../en-US/security-hardening.md)

本文给出 CyberStrikeAI 上线前和持续运行中的安全加固清单。

## 上线前必做

- 首次部署后立即修改 `admin` 初始密码（Web 界面或平台权限 → 用户管理）。
- 使用 HTTPS，或放在可信反向代理之后。
- 限制来源 IP、VPN 或堡垒机访问。
- 开启 `audit.enabled`。
- 不需要 C2 时设置 `c2.enabled: false`。
- 不暴露独立 HTTP MCP，除非设置强认证和网络隔离。
- 外部 MCP 只接可信服务。
- 备份 `config.yaml`、`data/`、自定义资源目录。

## 后台访问 IP 白名单

仅具有全局配置权限的管理员可以在“系统设置 → 安全设置”管理规则。保存前会重新验证密码和当前来源，启用后每次请求都会重新检查。单个地址按完整 IP 匹配，CIDR 必须写网络地址，例如 `192.0.2.0/24`。IPv4 映射地址按 IPv4 处理。规则无效或保存失败时保留上一次生效的配置。已保存的规则损坏时，服务会拒绝启动。

**直连与反向代理**

- 默认依据 TCP 对端地址判断。启用白名单后，未受信任的连接若携带常见代理头会被拒绝。无法确定当前 IP 时，管理页面不会允许保存。
- 反向代理部署时，在应用进程环境变量 `CYBERSTRIKE_TRUSTED_PROXIES` 中填写最后一跳代理的确切 IP，多个地址用英文逗号分隔，随后重启应用。例如，独占本机回环的可信 Nginx 可配置 `CYBERSTRIKE_TRUSTED_PROXIES=127.0.0.1`。不要填客户端 IP、网段或与不可信客户端共用的地址。
- 受信任代理必须覆盖 `X-Forwarded-For`，只传一个经验证的客户端 IP。缺失、重复、地址链或无效值都会被拒绝。不会回退到代理 IP，也不会使用其他头替代。下面的 Nginx 示例适用于直接接收客户端连接的代理。多层代理须先在边界核实真实来源。
- 用防火墙限制后端端口仅对受信任代理开放。关闭共享缓存并清除已有缓存。上线前从两个不同网络核对识别结果。若页面显示网关、代理或共享出口的地址，先解决地址识别问题。同一 NAT 出口的用户不能仅靠 IP 区分。
- 规则按单服务实例生效。多实例需在入口统一限制并在每个实例配置，不能依赖共享数据库实现跨进程热更新。后台访问限制不覆盖本地命令行、已启动的后台作业、出站机器人长连接或其他独立业务监听器。

**失联恢复**

优先从备用白名单地址登录并补充新 IP。如果所有管理地址均已变更，由服务器管理员停服并备份主数据库，在本机通过 SQLite 检查 `admin_ip_allowlist` 表的 `id=1` 行。将 `entries` 更新为包含新管理地址的 JSON 字符串数组，保持 `enabled=1` 并将 `revision` 加一。核对地址后再启动服务并验证允许和拒绝两种情况。主数据库路径以 `config.yaml` 的 `database.path` 为准。

## 反向代理建议

Nginx 基线：

```nginx
client_max_body_size 200m;
proxy_buffering off;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
```

建议额外加：

```nginx
add_header X-Content-Type-Options nosniff;
add_header Referrer-Policy no-referrer;
add_header X-Frame-Options DENY;
```

## HITL 白名单基线

推荐最小白名单：

```yaml
hitl:
  tool_whitelist:
    - read_file
    - glob
    - grep
    - tool_search
```

不要默认加入：

- `execute`
- WebShell 写入/执行工具
- C2 任务和 payload 工具
- 外部 MCP 高风险工具
- 删除、写入、上传、持久化相关工具

## 文件权限

建议：

```bash
chmod 600 config.yaml
chmod 700 data
```

生产环境使用独立系统用户运行：

```text
cyberstrike-ai:cyberstrike-ai
```

避免 root 运行，除非明确需要绑定低端口或访问特殊资源。

## 外部 MCP 审查

接入前确认：

- 工具是否能执行命令。
- 是否能读写本机文件。
- 是否会把数据发往第三方。
- 是否有自己的认证。
- 是否会返回不可信网页或模型内容。
- 是否需要容器隔离。

接入后：

- 高风险工具不进白名单。
- 定期检查工具列表变化。
- 审计配置变更。

## C2 和 WebShell

C2：

- 默认关闭。
- 演练窗口临时开启。
- Listener 端口与管理端口分离。
- 结束后清理 payload、session、task、event。

WebShell：

- 只保存授权目标。
- 使用清晰命名。
- 写入/删除/执行必须审批。
- 项目结束删除连接。

## 数据保留

建议：

- 审计：30-90 天。
- 工具监控：90-180 天。
- 上传附件：项目结束清理。
- C2/WebShell 输出：只保留报告需要的证据。
- 知识库：不放真实凭证和客户私密数据。

## 周期巡检

每周：

- 登录失败和异常 IP。
- 配置变更。
- 外部 MCP 增删改。
- 长时间运行工具。
- C2 是否被意外开启。
- WebShell 连接是否过期。
- 磁盘空间和数据库大小。

每个项目结束：

- 清理临时 workspace。
- 删除无用附件。
- 归档必要证据。
- 删除过期 WebShell/C2 资源。
- 导出审计记录。
