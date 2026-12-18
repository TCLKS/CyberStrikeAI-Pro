# 评估复核资料来源与许可

本次对照基线为 CyberStrikeAI-Pro 的 `2e6ce36`。下列版本用于复核数据来源和字段语义。没有引入外部执行引擎、第三方技能正文、命令、代理配置、模型权重、流量存档或运行时下载器。

## aimy-skill

参考 [Prohao42/aimy-skill 固定版本](https://github.com/Prohao42/aimy-skill/tree/78bbb84a848cad882c619c0b10d0b9b113db91e2) 中 `tools/output.py`、`engine/contract.py`、`tools/reporter.py` 的结果语义，以及 `bench/README.md`、`docs/report_writing.md` 和 `ai-mian/hack-skills/README_CN.md` 的质量评估、报告和技能组织方式。独立 MCP 只接受缩减后的字段，没有引入上游 MCP 服务或 CLI。

- 根项目为 MIT，Copyright (c) 2026 yangdada863。见 [AIMY-MIT.txt](AIMY-MIT.txt)。
- 内含的技能目录另有 MIT 声明，Copyright (c) 2026 VillanCh。见 [HACK-SKILLS-MIT.txt](HACK-SKILLS-MIT.txt)。

## ARTEX

参考 [BaaRai/ARTEX 固定版本](https://github.com/BaaRai/ARTEX/tree/9c5069c6534391fd9ee656457cd8d53c6e9aa185) 中关于证据引用、报告版本、交接、覆盖台账和公告复核的设计。ARTEX 主项目采用 AGPLv3。本项目独立实现工作规则和统计逻辑，未复制其程序或技能文本。

[知识包许可声明](https://github.com/BaaRai/ARTEX/blob/9c5069c6534391fd9ee656457cd8d53c6e9aa185/knowledge/NOTICE) 与[上游来源清单](https://github.com/BaaRai/ARTEX/blob/9c5069c6534391fd9ee656457cd8d53c6e9aa185/knowledge/data/sources.json) 对数据另行授权。下表的知识页保留各自许可，不改为仓库根许可证。

| 本仓库的知识库分类 | 数据源与快照 | 条目 | 适用条款 |
| --- | --- | ---: | --- |
| CWE 弱点编号 | [MITRE CWE](https://cwe.mitre.org/data/csv/1000.csv) · 2026-11-24 | 956 | [CWE Terms of Use](CWE-TERMS.txt) |
| ATT&CK 行为编号 | [MITRE ATT&CK Enterprise](https://github.com/mitre-attack/attack-stix-data) · 2026-11-24 | 706 | [ATT&CK License](ATTACK-LICENSE.txt) |
| WSTG 检查编号 | [OWASP Web Security Testing Guide](https://github.com/OWASP/wstg) · 2026-11-24 | 133 | 本分类的四个页面按 [CC BY-SA 4.0](WSTG-LICENSE.txt) 共享，见[许可说明](https://creativecommons.org/licenses/by-sa/4.0/) |

CWE™ Copyright © 2006-2026, The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

OWASP Web Security Testing Guide © OWASP Foundation. Creative Commons Attribution-ShareAlike 4.0 International.

## 数据变更与更新检查

ARTEX 的知识包对部分原始描述作了截短。PR #2 最初从固定版本 `knowledge/data/{cwe,attack,wstg}.json` 选取 `id` 和 `name` 两列，保留原名，按来源顺序分成 41 个 Markdown 页面并加中文用途说明。后续补齐（见[上游技能与知识吸收](../../zh-CN/upstream-absorption.md)）仍使用同一快照、同样 41 页和 1,795 条编号与原名，并补入上游的 `category`/`tactic`/`group`、状态、描述与原文链接；描述沿用上游截短，标有“……”的条目在快照中已截短。每页按首末编号命名，中间可能有空号。没有下载或执行来源仓库的生成脚本。

复核时按固定提交的 Git blob 校验输入。比较编号与原名是否逐条一致，拒绝重复、格式异常或含可执行标记的条目。更新数据前须重新核对来源、许可、差异、总数和分组。分发这些页面时请一并保留本目录的许可与署名。
