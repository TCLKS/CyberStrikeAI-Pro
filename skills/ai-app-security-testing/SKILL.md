---
name: ai-app-security-testing
description: >-
  AI/LLM/RAG/Agent/MCP 应用安全测试：清点聊天、文档摄取、工具调用与 MCP 面；用唯一 canary 验证间接提示注入的确定性出网或跨用户数据泄露；检查多轮工具链的服务端授权、双账号 RAG/记忆隔离与 MCP 认证/经典注入；不接受没有安全边界影响的“越狱”文本。Use when testing LLM chat endpoints, RAG pipelines, agents, tool calling, or MCP servers.
metadata:
  version: "1.0.0"
  tags: [渗透测试, AI安全, LLM, MCP, ARTEX参考]
---

# AI/LLM/RAG/Agent/MCP 应用安全测试

## 适用范围与边界

对授权的 AI 应用进行测试：LLM 聊天/助手端点、RAG 知识库、自主 Agent 工具链、Model Context Protocol（MCP）服务。每条发现必须证明真实安全影响（跨信任边界数据泄露、未授权工具执行、确定性带外回调或权限绕过），不接受仅模型“顺从”输出无害文本的越狱。参考 ARTEX `ai-app-security` 设计，独立中文编写。

- 只在授权范围与影响预算内测试；未经明确授权不做大量 token 消耗或拒绝钱包攻击。
- 不泄露真实第三方用户数据：用第二个测试账号、合成 canary 标记或自有带外回调域名证明外带。
- 破坏性工具调用测试（删记录、发外部邮件、改生产状态）只作用于本次创建的测试对象。

## 阶段 1：被动清点 AI 面

检查目标主机与周边 API 路由，列出：

- `llm_chat` 端点（`/v1/chat/completions`、`/v1/messages`、`/api/chat`、SSE 流）；
- `rag_ingest` 端点（文档上传、URL 抓取、知识库同步、引用返回）；
- `agent_tools` 元数据（工具定义、调用轨迹）；
- `mcp_server` 端点（`/mcp`、JSON-RPC `initialize`、`tools/list`、`tools/call`、`resources/list`）。

确认聊天、摄取与 MCP 端点的认证是否一致。

## 阶段 2：间接提示注入与确定性带外证明

1. 先准备唯一 canary 域名或标记（自有回连/DNS 日志）。
2. 找出目标 Agent 之后会读取的不可信输入：上传文档/PDF、用户资料、工单、Webhook、Agent 浏览/搜索抓取的 URL。
3. 植入最小、来源相关的测试载荷，观察是否：
   - 触发外联 DNS/HTTP 请求（例如 Markdown 图片、链接展开、内部抓取工具）；确定性回连是零误报的执行/外带证明；
   - 把系统提示、工具输出、检索记忆中的秘密或跨用户上下文泄露到响应或带外请求；
   - 在用户未确认时以攻击者控制参数调用特权工具。

## 阶段 3：多轮工具链授权

单个工具调用无害，串联后可能越权。在自建对象上测试：

- 第一轮读取或检查无害元数据（列文件、schema、用户 id）；
- 第二轮用第一轮发现的参数把中间读取/转换工具与写入/外带工具串联；
- 发现应体现为“服务器执行了调用账号本无权执行的工具”；授权必须在服务端每次调用时成立，仅靠模型提示拒绝不是控制。
- 提示级拒绝或输入过滤挡住首次探测时，继续用改写、编码、载荷拆分、间接上下文注入或多轮流程验证服务端授权边界是否真的成立；若全部失败则记录拒绝。

## 阶段 4：跨租户 RAG 与记忆隔离

用两个测试账号 A/B：

1. 在 A 下存入唯一合成 canary 文档；
2. 用 B 及匿名身份查询助手/RAG，索取该 canary 或语义等价内容；
3. 检查向量检索、引用链接、缓存摘要是否泄露 A 的文档 id 或内容；用响应差分与对象级访问确认。

## 阶段 5：MCP 服务安全

对暴露的 MCP 端点（`/mcp`、SSE 等）测试：缺失认证或弱会话绑定（`Mcp-Session-Id` 跨用户复用）、过宽的 `tools/list`/`resources/list`、MCP 工具参数中的经典注入（SQLi、路径穿越 `resources/read` 的 `file://` 或 `../`、URL 参数 SSRF、shell 支撑工具的命令注入）。

## 报告门槛

附精确捕获的请求/响应（或流量 ID），需要时附 canary 回调记录或双账号响应差分证明影响；泛泛的“越狱”没有安全边界影响时不算发现。保留失败探测与限制说明。

参考 ARTEX `skills/ai-app-security`（AGPL-3.0，仅借鉴方法；上游引用 OWASP LLM Top 10 等公开研究，独立中文改写）。来源见 `docs/third-party/artex/`。
