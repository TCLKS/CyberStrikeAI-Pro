# HackSkills 来源与许可

本目录记录 `skills/` 中导入的 HackSkills 技能资料。

## 来源

- 上游仓库：[Prohao42/aimy-skill](https://github.com/Prohao42/aimy-skill)，内含技能目录 `ai-mian/hack-skills`，作者声明 Copyright (c) 2026 VillanCh。
- 固定版本：`78bbb84a848cad882c619c0b10d0b9b113db91e2`（与 PR #2 记录一致；导入的 `LICENSE` 原文 SHA-256 为 `92b640638bf4ca37756dee0284c84c3600e8d17a7fa61ac8c179d79bdb3ef735`，与上游固定提交一致）。
- 许可：MIT，全文见 [LICENSE.txt](LICENSE.txt)。
- 上游索引副本：[README_CN.md](README_CN.md)（原样复制；其中条目标题与当前快照计数可能不同，本仓库实际为 104 个技能目录；文内相对链接沿用上游仓库布局，在本仓库中可能无法直接打开）。

## 导入范围

从 `ai-mian/hack-skills/skills/` 原样复制 104 个技能目录、共 160 个 Markdown 文件到本仓库 `skills/<name>/`：

- 每个技能目录的 `SKILL.md` 保留原 front matter（`name`、`description`）与正文。
- 随附的 `SCENARIOS.md`、`PAYLOAD_COOKBOOK.md`、`REFERENCE` 类补充文件保留在各自技能目录内，供按需加载。
- 未修改上游正文；只新增本说明与许可文件。未导入网页构建产物、脚本或站点资源；导入文件全部为 `.md`。

技能覆盖 18 个分类：侦察与方法论、API、认证与授权、注入、文件与路径、业务逻辑与会话、高级 Web、基础设施与网络、Linux/容器、Windows/AD、macOS、移动、Pwn、逆向工程、密码学、区块链/智能合约、AI/LLM、取证与隐写。

入口技能为 `skills/hack/SKILL.md`，按需路由到 `recon-for-sec`、`api-sec`、`auth-sec`、`injection-checking`、`file-access-vuln`、`business-logic-vuln` 等分类入口及深度专题技能。

## 使用与维护

- 仅用于已授权目标；技能中的命令、路径与工具名按实际环境选择。
- 更新上游时重新核对固定提交、文件数、front matter 与许可，再整体替换对应技能目录。
- 停用时可删除对应 `skills/<name>/` 目录（保留本目录许可与署名）；已运行的任务不会自动清除会话上下文。

其余说明见 [中文吸收指南](../../zh-CN/upstream-absorption.md) 与 `skills/README.md`。
