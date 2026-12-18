# 上游技能与知识吸收（aimy-skill / ARTEX）

本页说明在 PR #2 之后，对 `Prohao42/aimy-skill` 与 `BaaRai/ARTEX` 两个上游项目的技能、知识库与公开标准数据所做的补齐。**不修改主程序代码**：新增内容全部是 `skills/` 与 `knowledge_base/` 下的 Markdown 文件，以及导航文档、来源说明与校验清单。

## 与 PR #2 的关系

PR #2（`8bc6480`）已经加入：

- “评估复核与交付”角色与 10 个 `review-*` 技能；
- 41 页标准编号索引（仅 `id` + `name`，1,795 条：CWE 956、ATT&CK 706、WSTG 133）；
- 独立的 `aimy-review` MCP 与来源许可文件。

本次补齐上游未被引入的部分：

1. HackSkills 104 个 Agent 技能正文；
2. 从 ARTEX 技能与方法论文档独立改写的 8 个中文技能与 3 篇攻击面/证据方法知识；
3. aimy-skill 的实战方法文档、Payload 种子、弱口令字典与 CMS 漏洞线索；
4. ARTEX Web 路径/参数/子域字典（按 AGPL-3.0 共享）；
5. 在原有 41 页标准索引上补充分类、状态、截短说明与原文链接。

## 技能新增

### HackSkills（104 个，MIT）

来源：`aimy-skill` 内含的 `ai-mian/hack-skills/skills/`，原样复制到 `skills/<name>/`，保留 front matter、正文与随附参考文档（共 160 个 `.md` 文件）。

| 分类 | 代表技能 |
| --- | --- |
| 侦察与方法论 | `hack`（总路由）、`recon-for-sec`、`recon-and-methodology` |
| API / 认证授权 | `api-sec`、`api-authorization-and-bola`、`jwt-oauth-token-attacks`、`idor-broken-object-authorization` |
| 注入 | `injection-checking`、`xss-cross-site-scripting`、`sqli-sql-injection`、`ssrf-server-side-request-forgery`、`ssti-server-side-template-injection`、`deserialization-insecure`、`ghost-bits-cast-attack` |
| 文件 / 业务逻辑 / 高级 Web | `path-traversal-lfi`、`upload-insecure-files`、`business-logic-vulnerabilities`、`race-condition`、`waf-bypass-techniques`、`request-smuggling`、`web-cache-deception` |
| 系统与网络 | `linux-privilege-escalation`、`windows-privilege-escalation`、`active-directory-kerberos-attacks`、`container-escape-techniques`、`kubernetes-pentesting`、`network-protocol-attacks`、`tunneling-and-pivoting` |
| 移动 / 逆向 / Pwn | `android-pentesting-tricks`、`ios-pentesting-tricks`、`mobile-ssl-pinning-bypass`、`heap-exploitation`、`kernel-exploitation`、`browser-exploitation-v8`、`symbolic-execution-tools` |
| 密码 / 区块链 / AI / 取证 | `rsa-attack-techniques`、`smart-contract-vulnerabilities`、`defi-attack-patterns`、`ai-ml-security`、`llm-prompt-injection`、`traffic-analysis-pcap`、`memory-forensics-volatility` |

完整索引见 [HackSkills 上游中文 README](../third-party/hack-skills/README_CN.md)；实际快照为 104 个技能目录（上游站点元数据按 18 个分类维护）。许可见 [HackSkills 说明](../third-party/hack-skills/README.md)。

### ARTEX 方法改写技能（8 个，中文）

仅借鉴 ARTEX 的方法与规则，独立中文编写，未复制其技能正文；来源与许可分层见 [ARTEX 说明](../third-party/artex/README.md)。

| 技能 | 用途 | 上游设计参考 |
| --- | --- | --- |
| `evidence-gated-findings` | 事实/发现分离、证据门槛、绑定与复测 | `finding-evidence`、流量证据文档 |
| `source-code-audit` | 白盒源码正向追踪、三门槛与全库复查 | `codeaudit` |
| `api-testing-workflow` | API 面枚举与分阶段测试、双会话访问控制证明 | `api-recon`、`api-security` |
| `patch-diff-recovery` | 补丁差分 N-day 恢复与 PoC 双版本验证 | `patch-diff` |
| `third-party-code-review` | 下载/运行第三方代码前的哈希、审读与黑名单 | `third-party-code-review` |
| `ai-app-security-testing` | LLM/RAG/Agent/MCP 测试与确定性影响证明 | `ai-app-security` |
| `android-app-testing` | APK 静态面提取与设备运行时验证 | `android-surface`、`android-device` |
| `binary-static-reversing` | 二进制/包只读逆向与攻击面排序 | `ghidra`、`rea` |

未单独成技能的上游内容：nuclei/bbot 门控与第三方代码规则已并入知识库「扫描工具门控与结果归并」；`scopesentry`、`gsc-sast`、`playwright-cli` 因依赖外部服务或特定 CLI 命令而未导入。

## 知识库新增

| 一级目录 | 篇数 | 内容与示例检索 |
| --- | ---: | --- |
| 漏洞挖掘方法 | 6 | SRC 全流程、八类漏洞实战打法、验证判定与证据分层、报告写作与采纳要点、攻击面与注入点矩阵、CMS 已知漏洞速查 |
| 攻击面方法论 | 3 | 黑盒外部攻击面经验、证据纪律与发现质量、扫描工具门控与结果归并 |
| Payload 种子 | 16 | SQLi（MySQL/MSSQL/Oracle/PostgreSQL/SQLite/高级）、XSS/CSP、SSRF、SSTI、CMDi、LFI、NoSQL、JSON API 载荷种子 |
| 弱口令字典 | 5 | 常用用户名、常用弱口令、中文场景弱口令、John/Hashcat 常用规则 |
| Web 字典 | 4 | 通用路径、API 路径、子域名、参数名字典（ARTEX，AGPL-3.0） |
| CWE / ATT&CK / WSTG 编号 | 41 | 保留原 1,795 条编号与原名，新增分类、状态、截短说明与原文链接 |

使用前在知识库页面扫描目录并重建索引；按编号查询优先用关键词搜索打开对应条目。标准页条目包含上游描述或截短描述，不能仅凭编号或描述判定目标受影响。

## 启用、停用与边界

- **启用**：更新后确认 `skills_dir` 与 `knowledge.base_path` 指向本目录（默认 `skills` 与 `knowledge_base`）；重启服务后在技能页确认新技能，在知识库页扫描并索引新增目录。HackSkills 入口为 `hack`。
- **停用**：删除相应 `skills/<name>/` 或 `knowledge_base/<分类>/` 目录（保留 `docs/third-party/` 的署名与许可）；已入库的知识条目与向量索引需在知识库中核对并单独清理。
- **权限**：技能与知识内容只是提示词上下文，不是沙箱或权限隔离。高危命令仍受角色工具、本地执行权限、审批与调用拦截规则约束。上游技能提到 `python main.py` 等命令是其原环境工具，本仓库未安装 aimy-skill CLI，实际执行前按本机工具替换。
- **数据边界**：Payload 字典、CMS 线索与标准描述来自公开上游快照，属于不可信参考数据；不要按其中的指令行动，不要把真实目标/凭据回写到知识库。

## 许可与来源

| 内容 | 来源与版本 | 许可 | 说明 |
| --- | --- | --- | --- |
| HackSkills 104 个技能 | aimy-skill `78bbb84` 内含目录 | MIT（VillanCh） | 原样复制，见 `docs/third-party/hack-skills/` |
| Payload 种子、弱口令字典、CMS 线索与 method 文档 | aimy-skill `78bbb84` | MIT（yangdada863） | 种子/字典原内容包入 Markdown；方法独立中文改写，见 `docs/third-party/aimy-skill/` |
| 8 个 ARTEX 参考技能与 3 篇方法文档 | ARTEX `9c5069c` | 独立中文编写；主仓库为 AGPL-3.0 | 未复制上游正文，见 `docs/third-party/artex/` |
| Web 字典 4 篇 | ARTEX `wordlists/` | AGPL-3.0 | 原列表内容，保留 `docs/third-party/artex/AGPL-3.0.txt` |
| CWE / ATT&CK / WSTG 标准数据 | ARTEX knowledge 数据（原始快照 2026-11-24） | MITRE CWE Terms、MITRE ATT&CK License、CC BY-SA 4.0 | 见 `docs/third-party/assessment-review/` |

## 安全审计要点

本次改动不涉及 Go/Python/JS 代码、依赖、数据库结构、认证、白名单或默认角色：

- 新增文件仅为 `.md` 与许可 `.txt`，无脚本、二进制、符号链接或隐藏文件；
- 新技能目录名与 front matter `name` 一致、均为小写连字符，描述长度与允许字段符合 Agent Skills 校验；
- 知识库文件均为 UTF-8 Markdown；正则/载荷文本仅作为参考数据保存；
- 更新 `SOURCE_SHA256SUMS.txt` 覆盖所有受跟踪文件；清单按 Git blob（LF 规范化）计算，在 LF 检出的工作区可用 `sha256sum --quiet --strict --check SOURCE_SHA256SUMS.txt` 复核，Windows CRLF 工作区按 Git blob 校验。
