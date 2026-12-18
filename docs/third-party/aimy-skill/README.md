# aimy-skill 来源与许可

本目录记录从 aimy-skill 吸收到知识库与第三方许可的内容（不含其内含 HackSkills 技能，HackSkills 见 `../hack-skills/`）。

## 来源

- 上游仓库：[Prohao42/aimy-skill](https://github.com/Prohao42/aimy-skill)，固定版本 `78bbb84a848cad882c619c0b10d0b9b113db91e2`。
- 许可：MIT，Copyright (c) 2026 yangdada863，全文见 [LICENSE.txt](LICENSE.txt)。
- 下载快照 `aimy-skill-main.zip` 中的 `LICENSE` SHA-256 与 PR #2 固定提交一致：`adc9df03b1f430d8d532ce19c5fcdb810befaa955d89d9e2ac173650cfa5480c`。

## 本次吸收内容

| 上游路径 | 本仓库位置 | 处理方式 |
| --- | --- | --- |
| `payload_seeds/*.yml`（16 个） | `knowledge_base/Payload 种子/`（16 篇） | 原始 YAML 内容未改，包入 Markdown 代码块并加字段说明。 |
| `wordlists/top_users.txt`、`top_passwords.txt`、`top_passwords_cn.txt`、`john_custom.conf`、`hashcat_common.rule` | `knowledge_base/弱口令字典/`（5 篇） | 原文包入 Markdown 代码块。 |
| `data/cms_vulns.json` | `knowledge_base/漏洞挖掘方法/CMS 已知漏洞速查.md` | 转写为中文表格与检测特征说明。 |
| `docs/src_hunting.md`、`docs/vuln_playbooks.md`、`docs/claudesec-evolution.md`、`docs/report_writing.md`、`AGENTS.md` 与技能设计说明 | `knowledge_base/漏洞挖掘方法/`（6 篇） | 独立中文改写/合并，去除上游 CLI 依赖，保留方法论。 |
| `ai-mian/hack-skills/` | `skills/`（104 个技能目录） | 原样复制，见 `../hack-skills/`。 |

PR #2 已吸收的 `engine/contract.py`、`tools/output.py`、`tools/reporter.py`、`bench/README.md`、`docs/report_writing.md` 结果语义仍保留在复核技能与 `aimy-review` 中，本目录不重复记录。

PR #3 之后新增的 [aimy-tools](../../../mcp-servers/aimy-tools/README.md) 以 Go 独立复刻上游 98 个常规命令及 14 个 Kali 嵌套命令，并随附上游 `payload_seeds/`、`wordlists/` 与 `data/cms_vulns.json` 资产及 MIT 许可文本 `LICENSE.aimy-skill.txt`。它不引入 Python 运行时，Kali 命令默认关闭。

## 未吸收内容

- 上游 Python CLI、`tools/`、`engine/`、`cli/`、`tests/`、`bench/`、`aimy_mcp/` 运行时代码：不引入任何上游执行依赖，亦不直接运行上游脚本；`aimy-tools` 为独立 Go 实现。
- `data/cms_map.json`、`data/fingerprint.json`（主机级历史快照）与 `data/tools.json`（上游命令清单）：使用价值有限或与上游 CLI 绑定。
- 上游网页构建产物、站点脚本与图片。

来源说明与吸收概览见 [中文吸收指南](../../zh-CN/upstream-absorption.md)。
