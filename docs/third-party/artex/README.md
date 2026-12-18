# ARTEX 来源与许可

本目录记录从 ARTEX 吸收的知识、技能设计与第三方许可。ARTEX 主仓库采用 AGPL-3.0，全文见 [AGPL-3.0.txt](AGPL-3.0.txt)。

## 来源

- 上游仓库：[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)，固定版本 `9c5069c6534391fd9ee656457cd8d53c6e9aa185`。
- 下载快照 `ARTEX-main.zip` 中的 `knowledge/data/sources.json` SHA-256 与 PR #2 记录一致：`c3ae40ba0fd10f843d1c21a32d828a8d776b0f16ff678864680db6caa24a52c7`。
- 上游声明 `knowledge/data/` 数据不适用主仓库 AGPL，而按各自来源条款授权（见 `../assessment-review/` 的许可与署名）。

## 本次吸收内容

| 上游内容 | 本仓库位置 | 许可与处理 |
| --- | --- | --- |
| `knowledge/data/{cwe,attack,wstg}.json` | `knowledge_base/{CWE 弱点编号, ATT&CK 行为编号, WSTG 检查编号}/`（41 页） | 各自来源许可。PR #2 已取 `id`/`name`，本次补充 `category`、`status`、`description`、`url` 与截短标记，仍保留 1,795 条与页面分组。 |
| `wordlists/{common,api,subdomains,params}.txt` | `knowledge_base/Web 字典/`（4 篇） | 原列表内容未改，包入 Markdown 代码块；按 AGPL-3.0 共享，分发时需保留本目录的说明与许可。 |
| `docs/external-surface-methodology.md`、`skills/finding-evidence`、`docs/vulnerability-traffic-evidence.md`、`docs/rsi-lessons.md` | `knowledge_base/攻击面方法论/`（3 篇） | **独立中文整理**，仅借鉴方法与事实规则，未复制上游正文。 |
| `skills/finding-evidence`、`codeaudit`、`api-recon`、`api-security`、`patch-diff`、`third-party-code-review`、`ai-app-security`、`android-surface` + `android-device`、`ghidra` + `rea`、`nuclei-scan`、`bbot-recon` | `skills/` 下 8 个中文技能：`evidence-gated-findings`、`source-code-audit`、`api-testing-workflow`、`patch-diff-recovery`、`third-party-code-review`、`ai-app-security-testing`、`android-app-testing`、`binary-static-reversing` | **独立中文改写**，未复制上游技能正文，因此不引入 AGPL 正文；上游技能中注明源自 MIT/Apache-2.0 社区 playbook 的思路仅作方法来源。 |

PR #2 已吸收的 `docs/operator-advisory-review.md`、`docs/task-archive-storage.md`、`docs/vulnerability-traffic-evidence.md`、`skills/finding-evidence/SKILL.md` 的设计用于评估复核技能，本次增强标准页并补齐其余方法与技能。

## 未吸收内容

- Go 运行时、测试、脚本与数据库迁移（不修改本程序代码）。
- `skills/scopesentry`、`skills/gsc-sast`（依赖外部 ScopeSentry/GSC 服务或 MCP）、`skills/playwright-cli`（特定 CLI 命令参考）；后者的通用浏览器方法已在其他技能/知识中覆盖。
- `docs/task-archive-storage.md` 的 S3 归档实现细节、架构与部署文档。
- `wordlists/fetch-seclists.sh`（需联网下载的辅助脚本）。

## 许可分层

- ARTEX 主仓库代码与 `skills/` 原文为 AGPL-3.0。
- `knowledge/data/` 的 CWE、ATT&CK、WSTG 数据按各自条款授权，见 `../assessment-review/`。
- `knowledge_base/Web 字典/` 4 篇来自 ARTEX `wordlists/`，按 AGPL-3.0 共享。
- 其余知识文档与 8 个技能为独立中文编写，未复制 ARTEX 正文；若需追溯方法来源，以本说明为上。

吸收概览见 [中文吸收指南](../../zh-CN/upstream-absorption.md)。
