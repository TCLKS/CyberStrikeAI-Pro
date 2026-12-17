# aimy-review 本地复核 MCP

这个独立服务使用项目现有的 Go MCP SDK，通过标准输入输出处理脱敏数据。用途包括汇总 aimy-skill 导出的有限字段、对照多来源结果、计算覆盖率、核算质量指标和比较交接版本。无需安装 aimy-skill，不执行其命令，不加载上游脚本。

## 安装

在仓库根目录使用与主项目相同的 Go 工具链。服务只需编译一次，更新源码后重新编译。Linux 示例使用已有、仅管理员可修改的安装目录。

```sh
go test ./mcp-servers/aimy-review
go build -trimpath -o ./aimy-review ./mcp-servers/aimy-review
```

Windows 使用 `go build -trimpath -o aimy-review.exe ./mcp-servers/aimy-review`。把二进制放在专用目录，确保低权限用户和会话工作区无法替换它。不要把编译产物放进技能目录。容器部署使用容器内的可执行文件路径。

在 Web 的 **MCP 管理 → 添加外部 MCP** 中按下列格式填写 JSON。替换为实际绝对路径。此页面以服务名为第一层键。名称与“评估复核与交付”角色一致，如有同名服务，请先核查归属，勿覆盖。

```json
{
  "aimy-review": {
    "type": "stdio",
    "command": "/opt/cyberstrike/bin/aimy-review",
    "args": [],
    "disabled": true
  }
}
```

Windows 的路径可写作 `C:/CyberStrike/bin/aimy-review.exe`。先以禁用状态保存，由管理员核对来源、文件权限和角色范围后在页面启动。确认工具清单与下表完全一致。无需开放端口、设置密钥、启用全局凭证或自动审批。停用时从页面停止服务，移除配置即可。主程序与其他 MCP 可以继续使用。

## 五项工具

一次仅提交一个项目、一份范围内的脱敏数据。字段名区分大小写，额外字段、空编号、自由文本和错误类型会被拒绝。编号是一个大写前缀和 1 至 6 位正整数，不补前导零。请在本地完成脱敏，主程序和模型提供商可能保存工具输入。

| 工具 | 输入与规则 | 输出 |
| --- | --- | --- |
| `review_aimy_export` | 仅 `_meta` 与 `vulnerabilities`。格式版本为 1，状态为 `ok/error/timeout`。数组元素可含布尔值 `vulnerable`、`confirmed` 和 0 到 1 的数值 `confidence_score` | 阳性、阴性、未知、矛盾、受阻数量。分数不替代结论，空数组不表示通过 |
| `review_results` | `source` 用 R，`asset` 用 A，`control` 用 C，`revision` 用 B，可选 `evidence` 用 E。`status` 取 `ok/unknown/error/timeout`。`vulnerable` 为可选布尔值 | 按资产、控制、版本归组并保留证据编号。仅生成 `pending/blocked/conflict`，不自动确认风险 |
| `review_coverage` | `unit` 用 U。`state` 取 `pass/fail/pending/conflict/blocked/unassessed/excluded`。仅排除项需要 `approval`，用 P | 去重后按状态计数，计算覆盖率和已评估项通过率。审批引用仍需人工核实 |
| `review_quality` | `sample` 用 S。`expected` 取 `positive/negative`。`observed` 可额外取 `unknown` | TP、FP、FN、TN、未判定数、精确率、召回率、F1、误报率和判定覆盖率 |
| `review_changes` | `id` 用稳定的 F 编号。`snapshot` 为 `before/after`，两期均需提供。`revision` 用 B。`decision` 取 `pending/blocked/conflict/supported/refuted` | 仅按版本和裁决比较，给出新增、缺失、变更与不变的编号。缺失不等于结案 |

`review_aimy_export` 支持经过删减的 aimy v1 数组格式。只保留下例中的字段。原始材料可能包含身份、目标及正文，不要整份导入。缺失的布尔标志留空不传。若上游已将缺值默认化，先核对原始记录。这个工具按原始行数统计，去重使用 `review_results`。

其余工具的顶层为 `{"records":[...]}`。每批 1 至 100 条。重复编号且内容一致时只计一次，同号异值需先人工处理。`review_results` 的 F 编号按本批首次出现的顺序生成，不能直接跨批次关联。先由复核者确认并维护稳定编号，再比较快照。C 编号要细分到同一环境和命题，以免把不同问题合并。不同批次需另行去重，汇总时合并计数再算比率。

## 验收示例

以下五段是各工具的 `arguments`。可按顺序检查工具结果。

**review_aimy_export** 应有 1 项阳性、1 项阴性、1 项未知。只有分数的记录不能直接判为阳性。

```json
{"_meta":{"schema_version":1,"status":"ok"},"vulnerabilities":[{"vulnerable":true},{"vulnerable":false},{"confidence_score":0.9}]}
```

**review_results** 应有两个分组。同一版本的结论相反记冲突，另一个版本超时记受阻。

```json
{"records":[
  {"source":"R1","asset":"A1","control":"C1","revision":"B1","status":"ok","vulnerable":true,"evidence":"E1"},
  {"source":"R2","asset":"A1","control":"C1","revision":"B1","status":"ok","vulnerable":false,"evidence":"E2"},
  {"source":"R3","asset":"A1","control":"C1","revision":"B2","status":"timeout"}
]}
```

**review_coverage** 的覆盖率应为 1/2，通过率应为 1/1。

```json
{"records":[{"unit":"U1","state":"pass"},{"unit":"U2","state":"blocked"},{"unit":"U3","state":"excluded","approval":"P1"}]}
```

**review_quality** 应显示 1 个 TP 和 1 个未判定，判定覆盖率为 1/2。没有可用的阴性标签结果时，误报率返回 `null`。

```json
{"records":[{"sample":"S1","expected":"positive","observed":"positive"},{"sample":"S2","expected":"negative","observed":"unknown"}]}
```

**review_changes** 应显示 F1 变更、F2 缺失。

```json
{"records":[{"id":"F1","snapshot":"before","revision":"B1","decision":"pending"},{"id":"F1","snapshot":"after","revision":"B2","decision":"pending"},{"id":"F2","snapshot":"before","revision":"B1","decision":"supported"}]}
```

## 边界

比率以 0 至 1 的小数表示，分母为零时返回 `null`。每条 JSON-RPC 消息含换行最多 64 KiB。异常编码、嵌套过深、重复 JSON 键或超长帧会中止会话，需要重新连接。参数错误返回固定错误提示，不复述输入值。

服务不监听网络、不主动获取数据、不读用户文件、不写报告或数据库。它只检查数据形状及编号，不能判断授权、审批和证据是否真实。标准输入输出由宿主控制，不能替代操作系统级资源限制或主程序权限策略。详见[评估复核与交付指南](../../docs/zh-CN/assessment-review.md)。
