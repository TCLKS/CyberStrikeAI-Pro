> 本包已恢复原版模板界面。已安装上一版的用户，请优先按照 [原版界面修复说明](ORIGINAL_UI_RESTORE.md) 执行快速修复；不需要再次全量安装。下文保留后端功能说明，当前前端验证改为原版 JavaScript 与 DOM 测试。

# CyberStrikeAI 持续运行版：使用与升级

基于本次提供的 `CyberStrikeAI-main.zip` 完整源码（配置版本 v1.8.0）修改。交付包包含完整源码、更新后的前端静态文件、Pi 编译产物、回归测试和本机升级脚本。它不是官方新版本，也不是只有零散文件的补丁包。

## 三项变化

| 要求 | 本版行为 |
| --- | --- |
| 不再只显示 `unfinished_plan / agent run status is blocked` | 对未收敛的计划自动接着处理；已有结果保留，最终检查不会用这两条诊断覆盖正文。普通模式最多补跑两次，仍未完成时交付已取得结果并说明剩余事项，不会伪造“全部完成”。 |
| 去掉默认 10 小时总时限 | 未配置或 `agent.task_timeout_minutes: 0` 均为不限时。机器人和批任务也统一使用该配置。升级脚本会将原配置中的该字段设为 0，其余配置值保留。 |
| 对话页面持续运行开关 | 发送前开启“持续运行”，本轮忽略配置中的正数总时限；跨分段保留计划、轨迹和工具证据，持续处理迭代上限、阶段性回答、输出截断、未完成计划等情况。主代理完成后通过 `finish_task` / `exit` 交付最终结果。 |

持续运行期间，后台工具不会因为一次代理分段结束而被收尾逻辑取消；系统等待工具结束，再让代理核实结果。手动停止、必要的人为审批和不可恢复的错误仍然有效。单次 API 请求、具体工具自身的超时仍保留，用于处理真正卡死的操作；本版移除的是整项任务的默认总时限。

角色绑定工作流中的 Agent 节点也支持持续续跑：每个节点拥有独立计划，只继续当前节点，完成后再推进原流程，不重跑已经完成的图节点。工作流本身的分支条件、人工审批、工具节点超时及图结构约束保持原有语义。

## 页面使用

1. 升级完成后按 `Ctrl+F5` 强制刷新页面。
2. 进入对话，在输入框工具栏打开 **持续运行**，然后发送任务。
3. 执行期间过程记录默认折叠，阶段性正文不作为最终答案展示；任务结束后展开最终结果。必要时仍可展开过程记录查看。
4. 点击原有停止按钮可终止任务。开关在运行中禁用；开关值按当前浏览器和会话保存，新对话创建时会继承发送时的设置。

开关对新发送的任务生效，不能追溯改变升级前已经启动的任务。直接调用接口时，在原有 JSON 请求中增加 `"continuousRun": true`，流式与非流式入口均已接入。

模型会收到明确指令：及时使用现有 `upsert_project_fact` 保存事实，使用 `record_vulnerability` 保存已验证漏洞，并检查保存结果。事实库需要启用项目功能、将对话绑定项目并具有对应工具权限；漏洞入库同样受现有权限约束。开关不会把未验证的文字猜测自动转换成漏洞，也不会绕过工具权限。

## 在现有 Ubuntu / systemd 安装上升级

适用于原目录 `/root/CyberStrikeAI`、程序 `cyberstrike-ai`、配置 `config.yaml`、服务 `cyberstrikeai.service` 的安装。不要直接解压覆盖正在使用的目录，也不要使用官方在线更新来安装这个定制包。

先结束正在执行的任务，将 ZIP 上传至 `/root/`。需要已有 Go 1.25 或以上、Node.js 22.19 或以上、npm、Python 3、C 编译器及 unzip，且能访问 Go/npm 依赖源。本次验证使用 Go 1.26.5、Node.js 24.22.3、npm 11.19.1。

```bash
cd /root
mkdir -p CyberStrikeAI-longrun-source
unzip CyberStrikeAI-Pro-original-ui-source.zip -d CyberStrikeAI-longrun-source
cd /root/CyberStrikeAI-longrun-source/CyberStrikeAI-main
bash scripts/install-longrun.sh /root/CyberStrikeAI cyberstrikeai.service
```

请使用空的独立解压目录；不要将多次下载的不同包混合解压到同一目录。若安装目录或服务名不同，修改脚本的两个参数。

升级脚本执行顺序：

1. 检查服务启动目录、二进制和配置路径，避免升级到错误目录。
2. 在独立源码目录安装依赖、运行测试、编译服务端和 Pi 运行包，并验证原版前端；此阶段不停止现有服务。
3. 准备仅把任务总超时改为 0 的配置，备份将被替换的程序、配置与源码。
4. 停止服务、替换本版文件、启动服务，并检查 systemd 活跃状态；替换或启动检查失败时回滚文件并尝试启动原服务。

脚本不覆盖 `data/`、知识库、上传件、报告、outputs、roles、skills 或自定义 tools。它会更新计划执行模式的系统说明 `agents/orchestrator-plan-execute.md`。备份位于原目录旁的 `CyberStrikeAI-longrun-backup.*`，不是整套数据备份。启动检查确认进程活跃，不能代替你实际模型渠道的业务验证。

升级后可以检查：

```bash
systemctl status cyberstrikeai.service --no-pager
journalctl -u cyberstrikeai.service -n 80 --no-pager
```

随后打开页面确认出现“持续运行”，用一个小任务确认你配置的模型能调用工具并返回最终结果。旧 `config.yaml` 若仍显式保留 `600`，普通模式仍会按 600 分钟执行；使用随包升级脚本会迁移为 0，持续运行开关也会覆盖这一正数时限。

若需要主动回退，先停止服务，再用本次打印的备份目录替换下面的占位内容执行。此操作恢复本次被替换的程序、源码和配置，不回退数据库内容：

```bash
systemctl stop cyberstrikeai.service
python3 scripts/longrun-install-files.py rollback "$PWD" /root/CyberStrikeAI /root/CyberStrikeAI-longrun-backup.实际后缀 /tmp
systemctl start cyberstrikeai.service
```

## 非标准部署或自行编译

先在解压后的源码根目录运行：

```bash
bash scripts/verify-longrun.sh
```

该命令会完成 Pi 测试、页面 DOM 集成测试、Go 全量测试、升级文件替换/回滚测试及构建。输出 `.longrun-build/cyberstrike-ai`、配置迁移工具和 `.longrun-build/worker-path.txt` 指向的 Pi 运行包。当前默认界面直接使用 `web/templates/` 和 `web/static/` 中的原版资源；不需要 Vite 构建。

Docker、自定义启动脚本、外置配置、外置 Pi worker 等部署，请按原部署方式使用完整源码重建，并将实际配置中的 `agent.task_timeout_minutes` 改为 `0`。不要只替换 Go 源文件而继续运行旧二进制，也不要只换二进制而继续使用旧前端静态文件。

## 测试范围与边界

具体结果见包内 `verification/TEST_RESULTS.md`。验证覆盖真实 Pi worker、四种运行模式、多次自动续跑、计划状态跨段保留、证据跨段保留、最终文本入库、后台工具等待、取消、默认无截止时间、页面开关保存和请求传递，以及真实后端 HTTP/SSE 链路。

模型响应使用本地可控测试服务，没有访问真实漏洞测试目标。没有进行 10 小时以上的墙钟持续压测，也没有连接你的服务器或实际模型供应商验证。浏览器进程受本次执行环境限制无法启动，当前原版界面使用模板、原 JavaScript 和 DOM 集成测试验证；最新记录见 `ORIGINAL_UI_RESTORE.md`。

不限时表示不再因总计时器到期而停止，不表示能跨服务重启、系统崩溃或永久 API 故障自动完成。无进展且模型始终不提交结束信号时，持续运行可能持续消耗 tokens，仍可手动停止。服务重启不会自动恢复正在执行的进程。本版保留事实和漏洞工具的真实成功标准，不会为了显示成功而把未完成步骤伪造为完成。

官方在线更新可能覆盖这些定制修改；后续升级应以本版源码为基础合并，不要直接覆盖安装。
