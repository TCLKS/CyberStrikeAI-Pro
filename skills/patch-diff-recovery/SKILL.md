---
name: patch-diff-recovery
description: >-
  补丁差分 N-day 恢复：获取修复前后构建并哈希留证，对齐符号，比较中等相似度函数，读取新增的边界检查、锁、清零、引用计数与权限检查来推断缺陷类型，用仅在未修复版本崩溃的 PoC 验证，最后在修复版本确认干净结果。Use when a CVE has a patch but no public PoC, Patch Tuesday triage, backport gaps, or closed-source security patches.
metadata:
  version: "1.0.0"
  tags: [渗透测试, 补丁差分, N-day, ARTEX参考]
---

# 补丁差分 N-day 恢复

## 适用场景

1. 已知 CVE、有修复补丁但没有公开 PoC。
2. Patch Tuesday 分诊：在深入分析前按可利用性排序内核与驱动修复。
3. Backport 缺口：主线已修但发行版、LTS 或 OEM 未跟进。
4. 闭源安全补丁：只有公告与前后构建，需要从二进制差异恢复根因。

## 边界

- 只对自有实验室、书面授权设备或 CTF/靶场运行恢复出的 PoC；不要用未授权系统验证漏洞。
- 报告使用 `{target}`、`{host}`、`{user}` 占位符，不发布未脱敏主机名、IP 或用户名。
- 环境缺少工具时报告缺口并停止；不要编造 diff 输出或崩溃证据。

## 核心流程

1. **获取前后构建**：记录每个产物的 SHA-256，报告引用哈希而不是文件名。
   - Windows：从更新目录取修复前最后一个与修复后第一个 MSU 包，展开得到内核/驱动文件；按需下载对应符号。
   - Linux：下载两个版本的 `linux-image` 包并解包，恢复 vmlinux 与匹配的 dbgsym/System.map。
   - 第三方软件：取 N-1 与 N 安装包。
2. **对齐符号**：Windows 用符号服务器；Linux 用 vmlinux + System.map/dbgsym。
3. **函数级 diff**：用 Ghidra headless 工具（如 ghidriff）、BinDiff 或 Diaphora；优先分析相似度约 0.5–0.95 的函数——完全相同多为噪声，完全不同多为新增或重命名。
4. **读新增守卫、推断缺陷类**：

| 新增守卫/模式 | 可能的缺陷类 |
| --- | --- |
| `if (a + b < a)`、溢出内建函数 | 整数溢出 |
| 自旋锁/互斥锁 | 竞争（TOCTOU、double free） |
| `if (idx >= MAX)`、`if (len > buf_size)` | 越界读写 |
| 结构体清零/`memset` | 未初始化内存信息泄露 |
| 引用计数递减加检查 | UAF、引用计数错误 |
| 校验用户态指针（ProbeForRead/Write） | 未验证用户指针 |
| 访问检查/能力检查 | 缺失权限检查 |
| 删除或收紧 IOCTL 码 | 攻击面收缩（研究旧路径） |

按控制流与数据流判断，而不是按 token 级 diff；补丁常混有无关清理与重命名。

5. **编写并验证 PoC**：整数溢出用边界值（`INT_MAX-1`、`0xFFFFFFFF`）；竞争用并发线程反复打开/关闭加 ioctl；UAF 做分配、释放、重用；越界用刚好越过守卫的长度或索引。
6. **必须测试修复后构建**：仅未修复版本崩溃不算完整证明，修复版本必须运行干净；否则崩溃可能是环境问题。

## 警告

- 补丁也可能只是缩小攻击面而非彻底修复根因，原缺陷或许可从另一路径到达；把补丁当线索而非绝对真相。
- 缓解措施（如 CFG/XFG instrumentation）不是根因修复。
- 编译器差异是 diff 噪声；尽量用同一工具链构建，不要跨大版本编译器比较。
- 产物离开实验室前先匿名化。

## 交付与自检

给出：前后构建哈希、对齐符号信息、diff 目标函数与相似度、推断的缺陷类与依据、PoC 与未修复/修复版本结果、限制。自检：每一步都实际执行；diff、缺陷类判断与 PoC 证据在工作目录带哈希；记录修复版本的干净结果。

参考 ARTEX `skills/patch-diff`（AGPL-3.0，仅借鉴方法，独立中文改写；上游部分方法来自 MIT/Apache-2.0 社区 playbook）。来源见 `docs/third-party/artex/`。
