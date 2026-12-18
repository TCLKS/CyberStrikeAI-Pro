---
name: api-testing-workflow
description: >-
  API 测试工作流：先做静态与运行时 API 面枚举（包括无凭据壳、参数多采样与 OpenAPI 接口清点），再按认证、授权（BOLA/BFLA）、GraphQL、REST 输入校验、业务逻辑与差分、WebSocket、限流信任、数据暴露逐阶段测试；访问控制结论要求双会话或双角色证明并保存可回放请求。Use when testing REST, GraphQL, WebSocket, SOAP APIs or mobile backends.
metadata:
  version: "1.0.0"
  tags: [渗透测试, API安全, BOLA, ARTEX参考]
---

# API 测试工作流

## 适用范围与边界

对授权的 REST、GraphQL、WebSocket、SOAP API 做从面枚举到漏洞验证的系统测试。API 面枚举与漏洞攻击分开：先拿到完整接口/参数清单，再在影响预算内逐项验证。参考 ARTEX 的 api-recon 与 api-security 设计，独立中文编写。

## 阶段 1：发现与面枚举

- Spec 来源：`/swagger.json`、`/openapi.json`、`/api-docs`、`/v3/api-docs`、`/graphql`、JS bundle、robots.txt。
- 前端面枚举：解析入口 HTML → 下载并分析 JS chunk 提取端点路径、方法与参数组装对象；对 SPA 用运行时无凭据壳（拦截并 mock 登录/权限接口、返回结构正确且带成功业务码的空数据）让页面继续挂载，只记录前端还会发出的请求，不在 recon 阶段做越权/注入。
- 参数不能靠单次样本判断必填：使用多次样本差分、校验规则或错误驱动推断；记录每个端点的传输形态（query/json/form/graphql/multipart/path/加密包装）。
- 未文档化路径：先用小型路径字典或按标签收窄的模糊测试，控制请求数；GraphQL 内省分三层：完整查询、精简查询、最小 `__schema { types { name } }`。
- 大 JS 文件不要整文件读入上下文；批量提取后用行数/文件数核对，再按端点去重。

## 阶段 2：认证

- **JWT**：`alg: none`（去签名/改头）、算法混淆（RS256 公钥当 HS256 密钥）、弱 HMAC 字典、过期或篡改声明（`exp`/`iat`/`sub`/`role`）、`kid` 路径穿越/注入。
- **OAuth 2.0**：`redirect_uri` 操控窃取授权码、缺失 `state`、`Referer`/日志泄露 token、公共客户端缺失 PKCE。
- **GraphQL 认证**：GET 可达 mutation、批量查询绕过逐操作授权。

## 阶段 3：授权（BOLA / IDOR / BFLA）

- **对象级**：枚举数字 id、从其他响应收集 UUID、替换路径/请求体中的用户名或邮箱、双会话重放（A 的会话请求 B 的对象）。必须确认测试身份、资源归属与预期权限；仅 200 或相似响应体不证明 BOLA，使用响应差分并确认返回的是 B 的私有字段。
- **功能级**：普通用户调用管理接口、HTTP 方法切换（GET→PUT/PATCH/DELETE）、版本降级（`/v2/admin`→`/v1/admin`）、批量请求体追加管理员 id。

## 阶段 4：GraphQL 专项

内省泄露隐藏 schema、别名重载与批量查询放大、字段建议错误泄露 schema 名、未授权开放的 GraphiQL/playground、深层嵌套资源消耗（在影响预算内）、trace/debug 模式返回元数据。

## 阶段 5：REST 输入校验

每个端点测方法切换；Content-Type 篡改（JSON↔XML→XXE、multipart）；NoSQL 操作符注入（`{"username":{"$gt":""}}`）；URL 参数 SSRF；HTTP 参数污染；批量赋值（追加 `is_admin: true`）；路径穿越与命令注入。

## 阶段 6：业务逻辑与差分

同一 API 的 v1/v2 差分（状态码变化、字段移除、延迟回归）；admin/user/readonly 角色矩阵走同一流程；优惠券、余额、价格篡改；少量并发请求测 TOCTOU 竞争（不用压测工具）。

## 阶段 7–10：WebSocket、限流、数据暴露与交接

- **WebSocket**：升级握手发现端点；帧注入、帧内原型污染、超大消息、类型混淆、跨站 WebSocket 劫持。
- **限流信任**：`X-Forwarded-For`/`X-Real-IP` 伪造、路径大小写/尾斜杠变体绕过按路径限流；发现的是绕过机制本身，不用大流量放大。
- **数据暴露**：响应字段是否超出页面展示、分页枚举（`limit=10000`）、错误消息泄露栈/路径/SQL、GraphQL 嵌套越权、spec 暴露内部端点。
- **回归交接**：每个确认问题保存可回放请求（curl 或 HAR），标注可重复运行还是一次性（nonce/状态依赖）。

## 完成自检

- [ ] 每个执行阶段都有请求/响应/差分产物落在工作目录。
- [ ] 每个访问控制发现都由第二会话或第二角色证明。
- [ ] 报告不依赖未实际运行的工具或输出。
- [ ] 全程在授权范围与影响预算内，不导出真实用户数据。

参考 ARTEX `skills/api-recon`、`skills/api-security`（AGPL-3.0，仅借鉴方法，独立中文改写）。来源见 `docs/third-party/artex/`。
