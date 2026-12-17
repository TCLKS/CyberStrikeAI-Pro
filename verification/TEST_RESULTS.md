> 此文件记录上一版后端验证；当前默认 UI 已恢复为原版模板，最新 UI 验证见 `original-ui-*` 和根目录 `ORIGINAL_UI_RESTORE.md`。旧 React 前端记录不代表当前默认页面。

# 持续运行版验证记录

验证日期：2026-12-05。输入为本次提供的 CyberStrikeAI-main.zip（配置版本 v1.8.0）。环境：Linux amd64、Go 1.26.5、Node.js 24.22.3、npm 11.19.1。

GitHub 上传适配：已为 Self-update、Context memory、Process isolation 工作流补齐新增集成测试依赖的 Node/Pi 构建步骤；Self-update 同时安装前端 DOM 测试依赖。工作流 YAML 已解析检查，GitHub 托管运行器上的实际结果需推送后查看 Actions；此补充未改变应用运行代码。

## 已通过

| 检查 | 结果 | 覆盖范围 |
| --- | --- | --- |
| `go test ./...` | 全部通过 | 全项目 Go 测试，含新增超时、续跑、计划、结果保存、工作流节点隔离与配置迁移回归测试 |
| Pi 运行时 `npm test` | 21 项通过、0 跳过 | 真实 Pi SDK、工具结果与会话恢复、流式传输、取消等既有行为 |
| 前端 `npm run test:continuous-dom` | 2 项通过、0 跳过 | 真实 React 页面开关、按会话保存、刷新后恢复、真实请求钩子发送 continuousRun、过程折叠与最终结果展开 |
| 前端生产构建 | 通过 | 已更新 `web/static/app`，包内包含构建结果 |
| Go 服务与配置迁移工具构建 | 通过 | `cmd/server`、`cmd/longrun-config` |
| Pi 指纹运行包构建 | 通过 | 独立 `.builds` 运行包及依赖解析 |
| 升级文件事务测试 | 3 项通过 | 应用、回滚、保留用户数据、拒绝越界符号链接、修复未完整构建的运行包 |
| 完整实际文件替换演练 | 通过 | 对隔离目录替换并逐文件核对 16,668 个文件；复制后的 Pi 依赖可加载；配置迁移、回滚及用户数据保留通过 |
| 实际服务 HTTP/SSE 冒烟测试 | 通过 | 真实后端启动、首页 HTTP 200、登录、连续两次模型调用、仅一次最终回复、最终文本入库、任务释放 |
| `git diff --check` 与升级脚本语法检查 | 通过 | 无补丁空白错误，shell 语法有效 |

Go 的真实 Pi 集成测试覆盖 `single`、`deep`、`plan_execute`、`supervisor` 四种模式。每种模式经历创建计划、执行证据工具、到达分段轮数上限、拒绝过早结束、完成计划、忽略阶段性收尾、提交最终结果；断言共 6 次模型调用、证据工具只执行 1 次、最终结果正确入库，最早分段的证据 ID 仍被保留。

另有回归测试验证：超过普通续跑次数仍能继续；取消和审批不被绕过；后台工具完成前不被取消；完成信号恰好位于分段上限时不被误判；普通新请求不继承上一请求的计划；工作流不同节点的计划隔离且同节点跨分段保持上下文。

## 可重复执行

在源码根目录执行 `bash scripts/verify-longrun.sh`，会安装依赖并运行上述自动验证、构建与本地 HTTP 冒烟测试。只重跑已构建程序的 HTTP 测试可执行：

```bash
python3 scripts/test-longrun-http.py --report .longrun-build/http-smoke-result.json
```

测试使用临时数据库、临时会话与本机模拟模型，不调用真实模型供应商，也不测试外部目标。已有安装目录不会被此验证脚本替换；替换由独立的 `scripts/install-longrun.sh` 执行。

包内证据：`go-test-all.txt`、`runtime-and-frontend.txt`、`http-smoke-result.json`、`install-smoke-result.json`。测试输出未包含实际 API 凭据或测试服务临时管理员密码。

## 未验证的范围

- 未连接用户生产服务器，未实际调用用户配置的模型/API，也未在其 systemd 服务上升级。
- 未进行 10 小时以上的实际墙钟压力运行；总超时移除通过无截止时间断言、配置迁移及取消回归测试验证。
- 原生浏览器在本次执行环境中因系统套接字限制无法启动，Playwright 测试没有成功执行。页面验证使用真实组件的 DOM 集成测试，不能替代完整浏览器的布局、不同浏览器或网络代理兼容测试。已提供 `web/frontend/tests/chat-continuous.spec.mjs` 供支持浏览器的环境运行。
- 前端构建存在上游 lottie 依赖的 `eval` 提示，构建正常完成；本次未修改该依赖。

本版不保证跨进程崩溃或服务重启持续运行，不将不可恢复错误伪装为成功，不以普通阶段性回复代替最终交付。
