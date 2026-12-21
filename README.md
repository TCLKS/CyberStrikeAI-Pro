<div align="center">
  <img src="images/logo.png" alt="CyberStrikeAI-Pro 标志" width="200">
</div>

# CyberStrikeAI-Pro

CyberStrikeAI-Pro 是面向授权安全评估的开源平台。团队可以在同一工作区规划任务、审批操作、留存证据并复盘结果。对于耗时较长的任务，可以在对话中开启**持续运行**，分段处理并保留已有进度。

项目基于 Go 构建，集成 Pi 智能体、MCP 工具、检索增强生成（RAG）知识库、可视化工作流和攻击链分析。

[快速上手](#快速上手) · [后台访问 IP 白名单](#后台访问-ip-白名单) · [持续运行](#持续运行) · [版本升级与兼容性](#版本升级与兼容性) · [中文文档](docs/zh-CN/README.md) · [安全加固](docs/zh-CN/security-hardening.md)

> [!IMPORTANT]
> 仅可对自有系统或已获得明确授权的目标使用 CyberStrikeAI-Pro。在共享或生产环境启用高风险工具、WebShell 或 C2 前，请先阅读[安全模型](docs/zh-CN/security-model.md)和[安全加固指南](docs/zh-CN/security-hardening.md)。

## 界面与集成预览

<div align="center">

### 系统仪表盘概览

<table>
<tr>
<td width="50%" align="center">
<strong>浅色模式</strong><br/>
<img src="./images/dashboard.png" alt="系统仪表盘（浅色）" width="100%">
</td>
<td width="50%" align="center">
<strong>深色模式</strong><br/>
<img src="./images/dark.png" alt="系统仪表盘（深色）" width="100%">
</td>
</tr>
</table>

*仪表盘提供系统运行状态、安全漏洞、工具使用情况和知识库的全面概览，帮助用户快速了解平台核心功能和当前状态。*

<details>
<summary><strong>查看更多界面截图</strong></summary>

### 核心功能概览

<table>
<tr>
<td width="33.33%" align="center">
<strong>Web 控制台</strong><br/>
<img src="./images/web-console.png" alt="Web 控制台" width="100%">
</td>
<td width="33.33%" align="center">
<strong>任务管理</strong><br/>
<img src="./images/task-management.png" alt="任务管理" width="100%">
</td>
<td width="33.33%" align="center">
<strong>漏洞管理</strong><br/>
<img src="./images/vulnerability-management.png" alt="漏洞管理" width="100%">
</td>
</tr>
<tr>
<td width="33.33%" align="center">
<strong>WebShell 管理</strong><br/>
<img src="./images/webshell-management.png" alt="WebShell 管理" width="100%">
</td>
<td width="33.33%" align="center">
<strong>MCP 管理</strong><br/>
<img src="./images/mcp-management.png" alt="MCP 管理" width="100%">
</td>
<td width="33.33%" align="center">
<strong>知识库</strong><br/>
<img src="./images/knowledge-base.png" alt="知识库" width="100%">
</td>
</tr>
<tr>
<td width="33.33%" align="center">
<strong>技能管理</strong><br/>
<img src="./images/skills.png" alt="技能管理" width="100%">
</td>
<td width="33.33%" align="center">
<strong>智能体管理</strong><br/>
<img src="./images/agent-management.png" alt="智能体管理" width="100%">
</td>
<td width="33.33%" align="center">
<strong>角色管理</strong><br/>
<img src="./images/role-management.png" alt="角色管理" width="100%">
</td>
</tr>
<tr>
<td width="33.33%" align="center">
<strong>系统设置</strong><br/>
<img src="./images/settings.png" alt="系统设置" width="100%">
</td>
<td width="33.33%" align="center">
<strong>MCP stdio 模式</strong><br/>
<img src="./images/mcp-stdio2.png" alt="MCP stdio 模式" width="100%">
</td>
<td width="33.33%" align="center">
<strong>Burp Suite 插件</strong><br/>
<img src="./images/plugins.png" alt="Burp Suite 插件" width="100%">
</td>
</tr>
</table>

</details>

</div>

## 特性速览

### 智能体与编排

- 🤖 **智能体执行层**：将自然语言意图转化为受控、可审计的安全行动。
- 🧩 **Pi 编排**：支持单智能体及 Deep、Plan-Execute、Supervisor 多智能体模式。
- 🔀 **工作流**：通过智能体、工具、条件、审批和输出节点构建可复用流程。
- 🎭 **角色化测试**：为常见安全场景提供聚焦的提示词和工具策略。

### 工具与知识扩展

- 🧰 **安全工具**：提供 100+ 精选 YAML 工具配方，支持自定义扩展和按角色控制。
- 🔌 **MCP 集成**：支持 HTTP、stdio、SSE、外部 MCP 联邦和动态工具发现。
- ⏱️ **弹性工具执行**：阻塞型 MCP/工具调用交给后台进程执行，智能体只在限定时间内等待；支持通过 `execution_id` 分次等待、主动取消、按服务器熔断、限制并发和控制输出大小。
- 🎯 **智能体技能**：遵循标准 Skill 目录结构，支持渐进式按需加载。
- 📚 **知识库**：组合查询改写、向量检索、精排和结果后处理能力。
- 📋 **[评估复核与交付](docs/zh-CN/assessment-review.md)** 提供 10 个技能、19 篇中文指南和 1,795 条标准编号索引。选择同名角色即可整理脱敏材料，按需接入独立的 [aimy-review MCP](mcp-servers/aimy-review/README.md) 核算覆盖率、质量指标与版本差异；需要执行 aimy-skill 的扫描与利用命令时，可接入 Go 实现的 [aimy-tools MCP](mcp-servers/aimy-tools/README.md)。
- 🧩 **[上游技能与知识吸收](docs/zh-CN/upstream-absorption.md)** 在 PR #2 之后补充 HackSkills 104 个技能、8 个中文方法改写技能，以及漏洞挖掘、攻击面、Payload、弱口令、Web 字典和增强版标准编号索引；不修改主程序代码。
- 🖼️ **视觉分析**：使用独立视觉模型分析截图、验证码和 UI，对话中仅保留文字摘要。

### 安全治理与审计

- 🔐 **[后台访问 IP 白名单](#后台访问-ip-白名单)** 支持 IPv4、IPv6 和 CIDR 网段。管理员可在安全设置中添加当前 IP，保存后立即生效。
- 🧑‍⚖️ **人机协同**：支持审批模式、工具白名单、审计智能体复核和决策追踪。
- 🛡️ **调用拦截**：「安全防护」下配置 MCP 执行前正则拦截、提醒模板和试匹配，默认启用政府域名保护。详见[调用拦截](docs/zh-CN/tool-call-guard.md)。
- 🔐 **平台 RBAC**：支持多用户、系统及自定义角色、权限范围、资源归属和显式授权。
- 🔒 **安全与审计**：提供登录保护、审计日志、SQLite 持久化和行动证据留存。
- 📄 **结果治理**：数据库保存智能体实际收到的工具结果。恢复会话和展示详情时，系统会限制超长历史输出。详见[工具执行治理](docs/zh-CN/tool-execution-governance.md)。

### 安全运营管理

- 📁 **对话管理**：支持分组、置顶、重命名和批量管理。
- 📂 **项目与攻击链**：关联跨会话事实、风险评分、图谱视图和步骤回放。
- 🗂️ **资产管理**：统一归档和去重域名、IP、端口与服务，支持 XLSX/CSV 导入导出、高级筛选与保存视图、责任和业务属性、跨页批量维护、重复资产合并，并跟踪扫描覆盖、关联漏洞和风险状态。详见[资产管理指南](docs/zh-CN/asset-management.md)。
- 🛡️ **漏洞管理**：支持严重程度分级、状态流转、过滤和统计看板。
- 📋 **批量任务**：支持任务队列、编辑、状态跟踪和结果留存。
- 📱 **机器人接入**：支持个人微信、企业微信、钉钉、飞书、Telegram、Slack、Discord 和 QQ。

### 授权安全操作

- 🐚 **WebShell 管理**：提供连接管理、虚拟终端、文件操作和 AI 辅助工作流。
- 📡 **内置 C2**：提供监听器、加密 Beacon、会话、任务队列、Payload 辅助和实时事件。

> WebShell、C2 及其他高风险能力仅限自有系统或已获得明确授权的测试环境。使用前请阅读[安全模型](docs/zh-CN/security-model.md)和[安全加固指南](docs/zh-CN/security-hardening.md)。

## 插件

可选集成在 `plugins/` 目录下。

- **Burp Suite 插件**：`plugins/burp-suite/cyberstrikeai-burp-extension/`<br>
  构建产物：`plugins/burp-suite/cyberstrikeai-burp-extension/dist/cyberstrikeai-burp-extension.jar`<br>
  [查看中文说明](plugins/burp-suite/cyberstrikeai-burp-extension/README.zh-CN.md)
- **浏览器扩展（Chrome / Edge）**：`plugins/browser-extension/cyberstrikeai-browser-extension/`<br>
  在开发者工具的“网络”面板捕获流量并发送到 CyberStrikeAI-Pro 进行 AI 辅助安全测试，能力与 Burp 插件对齐。<br>
  安装：`chrome://extensions/` → 加载已解压 → F12 → **CyberStrikeAI** 标签页<br>
  打包产物：`plugins/browser-extension/cyberstrikeai-browser-extension/dist/cyberstrikeai-browser-extension.zip`<br>
  [查看中文说明](plugins/browser-extension/cyberstrikeai-browser-extension/README.zh-CN.md)

## 工具概览

系统预置 100+ 渗透/攻防工具，覆盖完整攻击链：

<details>
<summary><strong>查看完整工具分类</strong></summary>

- **网络扫描**：nmap、masscan、rustscan、arp-scan、nbtscan
- **Web 应用扫描**：sqlmap、nikto、dirb、gobuster、feroxbuster、ffuf、httpx
- **漏洞扫描**：nuclei、wpscan、wafw00f、dalfox、xsser
- **子域名枚举**：subfinder、amass、findomain、dnsenum、fierce
- **网络空间搜索引擎**：fofa_search、zoomeye_search、quake_search、shodan_search
- **API 安全**：graphql-scanner、arjun、api-fuzzer、api-schema-analyzer
- **容器安全**：trivy、clair、docker-bench-security、kube-bench、kube-hunter
- **云安全**：prowler、scout-suite、cloudmapper、pacu、terrascan、checkov
- **二进制分析**：gdb、radare2、ghidra、objdump、strings、binwalk
- **漏洞利用**：metasploit、msfvenom、pwntools、ropper、ropgadget
- **密码破解**：hashcat、john、hashpump
- **取证分析**：volatility、volatility3、foremost、steghide、exiftool
- **后渗透**：linpeas、winpeas、mimikatz、bloodhound、impacket、responder
- **CTF 实用工具**：stegsolve、zsteg、hash-identifier、fcrackzip、pdfcrack、cyberchef
- **系统辅助**：exec、create-file、delete-file、list-files、modify-file

</details>

工具定义、自定义方式与使用说明见[工具文档](tools/README.md)。

## 基础使用

### 快速上手

**环境要求**

- Go 1.25+（[下载安装](https://go.dev/dl/)，以 `go.mod` 为准）
- Python 3.10+（[下载安装](https://www.python.org/downloads/)）
- Node.js 22.19+ 和 npm（见 [Pi 运行时要求](runtime/pi/package.json)）

**获取并启动项目**

首先安装本程序所需要的工具软件

```bash
chmod +x install_cyberstrikeai_tools_ubuntu.sh
bash install_cyberstrikeai_tools_ubuntu.sh
```

可以使用下面的一键部署检查命令，默认安装最新分支

```bash
bash <<'INSTALL'
set -Eeuo pipefail
trap 'echo "安装在第 $LINENO 行失败，请保留上面的报错。" >&2' ERR

[[ $EUID -eq 0 ]] || {
  echo '请在 root 终端执行'
  exit 1
}

. /etc/os-release
case "$ID:$VERSION_ID" in
  ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;;
  *) echo '本脚本适用于 Ubuntu 22.04 / 24.04/ 26.04'; exit 1 ;;
esac

[[ -d /run/systemd/system ]] || {
  echo '需要使用 systemd 的 Ubuntu 主机'
  exit 1
}

CS_APP=/root/CyberStrikeAI
CS_REPO=https://github.com/TCLKS/CyberStrikeAI-Pro.git

[[ ! -e "$CS_APP" && ! -L "$CS_APP" ]] || {
  echo "$CS_APP 已存在，停止安装，避免覆盖现有数据。"
  exit 1
}

[[ -z "$(systemctl show cyberstrikeai.service -p DropInPaths --value 2>/dev/null || true)" ]] || {
  echo '检测到旧服务覆盖配置，请先检查：systemctl cat cyberstrikeai.service'
  exit 1
}

case "$(uname -m)" in
  x86_64)
    CS_GO_ARCH=amd64
    CS_NODE_ARCH=x64
    ;;
  aarch64|arm64)
    CS_GO_ARCH=arm64
    CS_NODE_ARCH=arm64
    ;;
  *) echo '仅支持 amd64 / arm64'; exit 1 ;;
esac

CS_TMP=$(mktemp -d)
trap 'rm -rf -- "$CS_TMP"' EXIT

export DEBIAN_FRONTEND=noninteractive
export PATH="/usr/local/go/bin:/root/go/bin:/root/.local/bin:/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export GOPROXY=https://proxy.golang.org,direct
export GOTOOLCHAIN=auto
export PIP_INDEX_URL=https://pypi.org/simple
export npm_config_registry=https://registry.npmjs.org/
export GOMAXPROCS=2

# 1. 安装基础工具和编译依赖
echo '[1/8] 安装基础工具和编译依赖'

apt-get update
apt-get install -y \
  software-properties-common ca-certificates curl wget git

add-apt-repository -y universe
apt-get update

apt-get install -y \
  build-essential cmake pkg-config \
  python3 python3-venv python3-pip python3-dev python3-yaml \
  libssl-dev libffi-dev libpcap-dev libsqlite3-dev \
  zlib1g-dev libxml2-dev libxslt1-dev \
  unzip zip p7zip-full xz-utils tar \
  vim nano jq rsync file sqlite3 \
  iproute2 iputils-ping dnsutils net-tools lsof \
  tcpdump netcat-openbsd socat whois \
  tmux screen htop ripgrep

# 2. 直接下载仓库默认分支，不依赖 Release 或版本标签
echo '[2/8] 下载 CyberStrikeAI-Pro 最新源码'

git clone --depth 1 "$CS_REPO" "$CS_APP"

cd "$CS_APP"

printf '源码分支：%s\n' "$(git branch --show-current)"
printf '源码提交：%s\n' "$(git rev-parse HEAD)"
git log -1 --format='提交时间：%ci%n提交说明：%s'

[[ -f go.mod && -f requirements.txt && -f config.example.yaml ]] || {
  echo '源码缺少必要文件，停止安装。'
  exit 1
}

[[ -f scripts/build-pi-runtime.sh ]] || {
  echo '源码缺少 scripts/build-pi-runtime.sh，停止安装。'
  exit 1
}

# 3. 检查 Go，不满足源码要求时安装官方最新稳定版
echo '[3/8] 检查并配置 Go'

CS_GO_REQUIRED=$(awk '$1 == "go" {print $2; exit}' go.mod)
[[ -n "$CS_GO_REQUIRED" ]] || {
  echo '无法从 go.mod 读取 Go 版本要求'
  exit 1
}

CS_GO_CURRENT=""
if command -v go >/dev/null 2>&1; then
  CS_GO_CURRENT="$(
    GOTOOLCHAIN=local go version 2>/dev/null |
      awk '{sub(/^go/, "", $3); print $3}' || true
  )"
fi

CS_GO_OK=0
if [[ "$CS_GO_CURRENT" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  if [[ "$(printf '%s\n' "$CS_GO_REQUIRED" "$CS_GO_CURRENT" |
           sort -V | head -n 1)" == "$CS_GO_REQUIRED" ]]; then
    CS_GO_OK=1
  fi
fi

if [[ "$CS_GO_OK" == 1 ]]; then
  printf '复用 Go %s，源码要求至少 %s\n' \
    "$CS_GO_CURRENT" "$CS_GO_REQUIRED"
else
  curl -fLsS --retry 3 \
    'https://go.dev/dl/?mode=json' \
    -o "$CS_TMP/go.json"

  CS_GO_RECORD=$(jq -er --arg a "$CS_GO_ARCH" '
    first(
      .[] |
      select(.stable == true) |
      .files[] |
      select(.os == "linux" and .arch == $a and .kind == "archive")
    ) |
    [.filename, .sha256] | @tsv
  ' "$CS_TMP/go.json")

  read -r CS_GO_FILE CS_GO_SHA <<< "$CS_GO_RECORD"

  curl -fL --retry 3 \
    "https://go.dev/dl/$CS_GO_FILE" \
    -o "$CS_TMP/go.tar.gz"

  printf '%s  %s\n' "$CS_GO_SHA" "$CS_TMP/go.tar.gz" |
    sha256sum -c -

  tar -xzf "$CS_TMP/go.tar.gz" -C "$CS_TMP"
  rm -rf -- /usr/local/go
  mv "$CS_TMP/go" /usr/local/go
fi

printf '%s\n' 'export PATH=/usr/local/go/bin:$PATH' \
  > /etc/profile.d/cyberstrikeai-go.sh

hash -r
go version

# 4. 检查 Node.js / npm，缺少时安装官方 Node.js 24
echo '[4/8] 检查并配置 Node.js 和 npm'

if command -v node >/dev/null 2>&1 &&
   node -e '
     const [major, minor] = process.versions.node.split(".").map(Number);
     process.exit(major > 22 || (major === 22 && minor >= 19) ? 0 : 1);
   ' &&
   npm --version >/dev/null 2>&1
then
  echo '复用已安装的 Node.js 和 npm'
else
  curl -fLsS --retry 3 \
    'https://nodejs.org/download/release/latest-v24.x/SHASUMS256.txt' \
    -o "$CS_TMP/SHASUMS256.txt"

  CS_NODE_FILE=$(awk -v arch="$CS_NODE_ARCH" '
    $2 ~ ("^node-v24\\.[0-9]+\\.[0-9]+-linux-" arch "\\.tar\\.xz$") {
      print $2
      exit
    }
  ' "$CS_TMP/SHASUMS256.txt")

  [[ -n "$CS_NODE_FILE" ]] || {
    echo '未找到对应架构的 Node.js 安装包'
    exit 1
  }

  CS_NODE_VERSION="${CS_NODE_FILE#node-}"
  CS_NODE_VERSION="${CS_NODE_VERSION%%-linux-*}"

  curl -fL --retry 3 \
    "https://nodejs.org/download/release/$CS_NODE_VERSION/$CS_NODE_FILE" \
    -o "$CS_TMP/$CS_NODE_FILE"

  (
    cd "$CS_TMP"
    awk -v file="$CS_NODE_FILE" '$2 == file' SHASUMS256.txt |
      sha256sum -c -
  )

  install -d /usr/local/lib/nodejs /usr/local/bin
  tar -xJf "$CS_TMP/$CS_NODE_FILE" -C /usr/local/lib/nodejs

  CS_NODE_DIR="/usr/local/lib/nodejs/${CS_NODE_FILE%.tar.xz}"

  for CS_PROGRAM in node npm npx; do
    ln -sfnT "$CS_NODE_DIR/bin/$CS_PROGRAM" \
      "/usr/local/bin/$CS_PROGRAM"
  done
fi

hash -r
node --version
npm --version
python3 --version

# 5. 安装 Python 依赖、构建 Pi 运行时和主程序
echo '[5/8] 安装依赖并编译 CyberStrikeAI-Pro'

cd "$CS_APP"

python3 -m venv venv
venv/bin/python -m pip install --upgrade pip setuptools wheel
venv/bin/python -m pip install -r requirements.txt

go mod download

echo '正在构建 Pi 运行时……'
bash scripts/build-pi-runtime.sh

echo '正在编译主程序……'
CGO_ENABLED=1 go build -v -p 1 -o cyberstrike-ai ./cmd/server

install -m 600 config.example.yaml config.yaml

# 6. 补齐常用工具，已经安装的直接复用
echo '[6/8] 检查常用工具，保留 /opt/cyberstrike-tools'

CS_FAILED=()

for CS_TOOL in \
  nmap masscan sqlmap nikto gobuster hydra hashcat john binwalk
do
  if command -v "$CS_TOOL" >/dev/null 2>&1; then
    printf '复用已有工具：%s\n' "$CS_TOOL"
  else
    printf '安装工具：%s\n' "$CS_TOOL"
    if ! apt-get install -y "$CS_TOOL"; then
      CS_FAILED+=("$CS_TOOL")
    fi
  fi
done

while read -r CS_TOOL CS_MODULE; do
  if command -v "$CS_TOOL" >/dev/null 2>&1; then
    printf '复用已有工具：%s\n' "$CS_TOOL"
  else
    printf '安装工具：%s\n' "$CS_TOOL"
    if ! GOBIN=/usr/local/bin go install -p 1 "$CS_MODULE"; then
      CS_FAILED+=("$CS_TOOL")
    fi
  fi
done <<'GOTOOLS'
ffuf github.com/ffuf/ffuf/v2@latest
nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
GOTOOLS

# 7. 配置 root 运行和开机自启
echo '[7/8] 配置 systemd 服务'

cat > /etc/systemd/system/cyberstrikeai.service <<'SERVICE'
[Unit]
Description=CyberStrikeAI-Pro
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/root/CyberStrikeAI
Environment="HOME=/root"
Environment="VIRTUAL_ENV=/root/CyberStrikeAI/venv"
Environment="PATH=/root/CyberStrikeAI/venv/bin:/usr/local/go/bin:/root/go/bin:/root/.local/bin:/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Environment="GOPROXY=https://proxy.golang.org,direct"
Environment="GOTOOLCHAIN=auto"
Environment="npm_config_registry=https://registry.npmjs.org/"
ExecStart=/root/CyberStrikeAI/cyberstrike-ai --config /root/CyberStrikeAI/config.yaml --https
Restart=always
RestartSec=5
TimeoutStopSec=30
KillMode=control-group
LimitNOFILE=65535
UMask=0077
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SERVICE

CS_START_TIME=$(date '+%Y-%m-%d %H:%M:%S')

systemctl daemon-reload
systemctl enable cyberstrikeai.service
systemctl restart cyberstrikeai.service

# 8. 检查服务和网页
echo '[8/8] 检查服务启动状态'

CS_READY=0

for CS_ATTEMPT in $(seq 1 60); do
  if systemctl is-active --quiet cyberstrikeai.service &&
     curl -kfsS --max-time 3 \
       https://127.0.0.1:8080/ -o /dev/null 2>/dev/null
  then
    CS_READY=1
    break
  fi
  sleep 2
done

if [[ "$CS_READY" != 1 ]]; then
  echo '服务启动检查失败，最近日志如下：'
  journalctl -u cyberstrikeai.service -n 100 --no-pager
  exit 1
fi

systemctl status cyberstrikeai.service --no-pager -l

CS_PID=$(systemctl show cyberstrikeai.service -p MainPID --value)
ps -o user,uid,pid,args -p "$CS_PID"

# 查看首次启动生成的管理员登录信息
journalctl -u cyberstrikeai.service \
  --since "$CS_START_TIME" --no-pager -o cat |
  grep -i -A 6 -B 2 \
    -E 'ADMIN SETUP REQUIRED|password|密码' || true

if (( ${#CS_FAILED[@]} )); then
  printf '\n以下可选工具未安装完成：%s\n' "${CS_FAILED[*]}"
fi

printf '\n安装完成：TCLKS/CyberStrikeAI-Pro\n'
printf '源码提交：%s\n' "$(git rev-parse --short HEAD)"
echo '安装目录：/root/CyberStrikeAI'
echo '运行用户：root'
echo '开机自启：已启用'
echo '访问地址：https://服务器IP:8080'
INSTALL
```
或者使用下面命令

```bash
git clone https://github.com/TCLKS/CyberStrikeAI-Pro.git
cd CyberStrikeAI-Pro
chmod +x run.sh && ./run.sh
```

脚本会检查 Go 和 Python 环境，创建 Python 虚拟环境，安装依赖，构建项目并启动服务。

**首次登录**

1. 终端显示 `● ONLINE` 后，打开其下方的实际地址。默认地址为 `https://127.0.0.1:8080/` 或 `https://localhost:8080/`，端口由 `config.yaml` 中的 `server.port` 指定。
2. 默认 HTTPS 使用本地自签名证书。首次访问请先核实证书和服务地址。妥善保存终端在 `ADMIN SETUP REQUIRED` 下仅显示一次的 `admin` 初始密码，登录后立即修改。其他账号可在“平台权限 → 用户管理”中创建。

**网络设置**

`run.sh` 默认使用项目根目录的 `config.yaml`，并以 `--https` 启动。生产环境请在 `server.tls_cert_path` 和 `server.tls_key_path` 中配置正式证书。手动启动时可使用 `--https` 或环境变量 `CYBERSTRIKE_HTTPS=1`。如需在本地使用明文 HTTP，可执行 `./run.sh --http`，并以 `http://` 访问。

**首次配置**

1. **配置 AI 通道**（首次使用前必填）
   - 进入 `系统设置` → `基本设置` → `AI 通道配置`，新增或编辑通道，填写 API 提供商、服务地址、API 密钥、模型和令牌上限，点击 **保存更改**。左侧通道列表支持设为默认、复制、删除和批量探活。
     ```yaml
     ai:
       default_channel: openai-main
       channels:
         openai-main:
           name: OpenAI 主通道
           provider: openai_compatible
           api_key: "${OPENAI_API_KEY}"
           base_url: "https://api.openai.com/v1"  # 或 https://api.deepseek.com/v1
           model: "gpt-4o"  # 或 deepseek-chat, qwen3-max 等
           max_total_tokens: 120000
           max_completion_tokens: 16384
     ```
   - 或启动前直接编辑 `config.yaml` 文件。`ai.default_channel` 会作为新对话和未显式选择通道任务的默认模型；对话页也可以在会话设置里选择某个已保存通道。
2. **安装安全工具（可选）**　按需安装 `tools/` 目录中的工具；未安装的工具在执行时会自动跳过或改用替代方案。常用示例：

   **macOS（Homebrew）：**
   ```bash
   brew install nmap masscan sqlmap nikto gobuster ffuf hydra hashcat nuclei subfinder
   ```

   **Linux（Kali / Debian / Ubuntu）：**
   ```bash
   sudo apt update
   sudo apt install -y nmap masscan sqlmap nikto gobuster hydra hashcat john binwalk
   # 部分发行版需自行安装：ffuf、nuclei、subfinder 等可用 go install 或见各工具官网
   ```

   完整工具列表见 `tools/` 目录；各工具安装方式以官方文档为准。

**其他启动方式**

如果 `-config` 参数有误，请按终端中的提示修正路径。

```bash
# 直接运行（需自行配环境）；与 run.sh 默认一致可加 --https
go run ./cmd/server --https

# 手动编译
go build -o cyberstrike-ai ./cmd/server
./cyberstrike-ai --https
```

若日志出现 `client sent an HTTP request to an HTTPS server`，说明仍有客户端用 **`http://`** 访问只提供 HTTPS 的端口，请改为 **`https://`**。

**说明：** Python 虚拟环境（`venv/`）由 `run.sh` 自动创建和管理。需要 Python 的工具（如 `api-fuzzer`、`http-framework-test` 等）会自动使用该环境。

### 后台访问 IP 白名单

白名单默认关闭。使用管理员账号进入 **系统设置 → 安全设置 → 后台访问 IP 白名单**，在“修改密码”下方操作。

1. 核对“当前访问 IP”，确认是自己的出口地址。使用反向代理时，先按[可信代理设置](docs/zh-CN/security-hardening.md#后台访问-ip-白名单)配置并核实来源，切勿直接放行共享代理地址。
2. 点击 **加入当前 IP**，再按需添加其他地址。每行一条，最多 256 条，支持单个地址和网段，例如 `192.0.2.10`、`2001:db8::10`、`198.51.100.0/24`。示例地址请换成实际值。
3. 打开 **启用 IP 白名单**，输入当前登录密码并点击 **保存白名单**。启用时，空名单、无效地址、`/0` 或未包含当前 IP 的规则都会被拒绝。
4. 保留当前会话，从另一个未授权网络检查首页和登录接口是否返回 HTTP 403。停用时需关闭开关、输入密码并确认保存。

规则覆盖后台页面、静态资源、登录、API、WebSocket、流式请求、HTTP 跳转和独立 MCP HTTP 端口。启用后没有本机或已登录账号的例外。已移出名单的长连接会断开，已提交的后台任务不会自动撤销。白名单内的用户仍需登录并通过权限检查。

如有机器人回调、健康检查或共享出口，请先核对来源。规则保存在主数据库中，重启后仍生效。更换公网 IP 前请准备备用管理地址。详见[适用范围与失联恢复](docs/zh-CN/security-hardening.md#后台访问-ip-白名单)。

### 持续运行

在对话输入框的工具栏打开**持续运行**，再发送任务。开关只对新发送的任务生效，运行中无法切换。浏览器会按会话保存设置，新对话会继承发送时的选择。升级后如未看到开关，可以按 `Ctrl+F5` 刷新页面。

| 项目 | 普通模式 | 持续运行模式 |
| --- | --- | --- |
| 任务总时限 | 由 `agent.task_timeout_minutes` 决定，未配置或设为 `0` 时不限时 | 本轮忽略已配置的正数总时限 |
| 计划尚未完成 | 最多自动补跑两次，随后交付已有结果并说明剩余事项 | 跨分段保留计划、轨迹和工具证据，继续处理未完成事项 |
| 结果展示 | 保留已有正文，避免诊断信息覆盖结果 | 默认折叠过程记录，可随时展开。任务结束后展示最终结果 |

机器人和批量任务也使用上述总时限配置。旧配置中的 `600` 仍代表 600 分钟。持续运行不会取消单次请求或工具自身的超时，人工审批、手动停止和不可恢复的错误仍然有效。服务重启后，正在执行的进程不会自动恢复。长任务可能持续消耗模型额度，请留意进度，必要时点击**停止**。

<details>
<summary>查看工作流、接口和验证范围</summary>

后台工具可以跨分段运行，智能体会等待工具结束并核实结果。在角色绑定的工作流里，每个智能体节点独立维护计划，仅当前节点续跑，已完成的节点不会重复执行。工作流的分支条件、审批、工具超时和图结构约束保持不变。

流式与非流式接口均支持在请求中传入 `"continuousRun": true`。主智能体通过 `finish_task` 或 `exit` 提交结果。未完成时，`unfinished_plan` 或 `agent run status is blocked` 等诊断信息不会替换已有正文。

项目事实和已验证漏洞依然受权限控制。记录项目事实需要启用项目功能、绑定会话并具备相应权限。系统会检查 `upsert_project_fact` 与 `record_vulnerability` 的写入结果，未验证的推测不会自动入库。

[历史验证记录](verification/TEST_RESULTS.md)涵盖 Pi 运行时、四种运行模式、跨段保留计划与证据、取消、最终结果保存以及 HTTP/SSE 链路。测试使用本地模拟模型服务，未进行超过 10 小时的连续压力测试或真实模型供应商验证。

</details>

### 版本升级与兼容性

升级前请阅读[本仓库的发布说明](https://github.com/TCLKS/CyberStrikeAI-Pro/releases)，核对配置、数据库和 API 变更，并备份 `config.yaml`、`data/` 和自定义文件。

**通过 Git 克隆的安装**

在“系统设置 → 一键更新”中将更新源设为本仓库，也可以在 `config.yaml` 中设置以下字段。留空会使用上游仓库，可能导致版本不匹配。

```yaml
update:
  repo: "https://github.com/TCLKS/CyberStrikeAI-Pro.git"
```

先用 `./cyberstrike-ai -check-update` 核对更新源。确认后可在控制台更新，或运行 `./cyberstrike-ai -update`。更新程序会拉取默认分支、快进合并、重新编译并替换程序，保留本地角色、技能、工具、智能体、知识库、数据及配置，仅同步配置中的版本号。若本地源码已修改或提交历史分叉，更新会停止。需要回退时运行 `./cyberstrike-ai -update-rollback`。

在 Git 工作区中，`upgrade.sh` 调用同一套更新逻辑，`--repo` 和 `--tag` 不生效。具体流程见[部署指南](docs/zh-CN/deployment.md)。

**通过源码压缩包安装**

没有 Git 记录的目录可以在“一键更新”中指定本仓库并选择“预览并接入”，也可以使用以下脚本从本仓库获取正式版。

```bash
chmod +x upgrade.sh
./upgrade.sh --repo TCLKS/CyberStrikeAI-Pro --check
./upgrade.sh --repo TCLKS/CyberStrikeAI-Pro
```

脚本优先读取 `--repo`，其次读取环境变量 `GITHUB_REPO`。可选参数包括 `--tag vX.Y.Z`、`--no-venv` 和 `--yes`。下载需要 `curl` 或 `wget`，同步文件需要 `rsync`。遇到 GitHub API 限流时可通过环境变量 `GITHUB_TOKEN` 提供凭证，请勿将令牌写入仓库。升级失败时可从 `.upgrade-backup/` 恢复配置和数据，再运行 `./run.sh`。

<details>
<summary>已有 Ubuntu / systemd 服务的升级与回滚</summary>

以下示例假设已有安装目录为 `/root/CyberStrikeAI-Pro`，程序名为 `cyberstrike-ai`，服务名为 `cyberstrikeai.service`。如果现有服务使用其他目录或名称，请按实际值修改参数。先结束运行中的任务并备份数据，将新版本源码放在独立目录中，不要直接覆盖运行目录。

除上面的环境要求外，还需要 C 编译器和可访问的 Go、npm 依赖源。进入**新版源码根目录**，以管理员身份执行以下命令。

```bash
bash scripts/install-longrun.sh /root/CyberStrikeAI-Pro cyberstrikeai.service
```

脚本会先核对服务目录、程序和配置路径，在独立目录完成测试与构建，然后备份被替换的文件并把 `agent.task_timeout_minutes` 迁移为 `0`。服务仅在替换文件时停止。启动检查失败时，脚本会尝试恢复文件并重启原服务。

脚本保留数据、知识库、上传文件、报告、输出、角色、技能和自定义工具，并更新 `agents/orchestrator-plan-execute.md`。备份位于安装目录旁的 `CyberStrikeAI-Pro-longrun-backup.*`，只包含被替换的文件。升级后请检查服务状态，并确认对话能正常返回最终结果。

```bash
systemctl status cyberstrikeai.service --no-pager
journalctl -u cyberstrikeai.service -n 80 --no-pager
```

手动回滚时，将下面的备份路径替换为升级脚本打印的实际路径。在新版源码根目录执行以下操作。回滚只恢复程序、源码和配置，数据库内容保持不变。

```bash
systemctl stop cyberstrikeai.service
python3 scripts/longrun-install-files.py rollback "$PWD" /root/CyberStrikeAI-Pro /root/CyberStrikeAI-Pro-longrun-backup.实际后缀 /tmp
systemctl start cyberstrikeai.service
```

自行编译或使用非标准部署时，可用 `bash scripts/verify-longrun.sh` 进行验证和构建。产物包括 `.longrun-build/cyberstrike-ai`、配置迁移工具和 `.longrun-build/worker-path.txt` 指向的 Pi 运行包。请按原部署方式同步更新服务程序、运行包和静态资源，避免混用新旧文件。

</details>

## 配置

请以 [`config.example.yaml`](config.example.yaml) 作为权威配置模板，只复制当前环境需要的配置。最少需要配置服务监听地址和一个 AI 通道：

```yaml
server:
  host: "127.0.0.1"
  port: 8080
ai:
  default_channel: openai-main
  channels:
    openai-main:
      provider: openai_compatible
      api_key: "${OPENAI_API_KEY}"
      base_url: "https://api.openai.com/v1"
      model: "your-model"
```

`openai` 是兼容旧版本的运行时字段，新配置优先维护 `ai.channels`。不要提交真实凭证。将服务暴露到 localhost 之外前，请阅读[配置参考](docs/zh-CN/configuration.md)、[推荐配置画像](docs/zh-CN/configuration-profiles.md)和[安全加固指南](docs/zh-CN/security-hardening.md)。

## 相关文档

- **新用户：** [部署指南](docs/zh-CN/deployment.md) → [配置参考](docs/zh-CN/configuration.md) → [排错指南](docs/zh-CN/troubleshooting.md)
- **运维人员：** [配置画像](docs/zh-CN/configuration-profiles.md) → [安全加固](docs/zh-CN/security-hardening.md) → [运维手册](docs/zh-CN/runbooks.md)
- **集成开发：** [API 参考](docs/zh-CN/api-reference.md) → [API 示例](docs/zh-CN/api-recipes.md) → [MCP 联邦](docs/zh-CN/mcp-federation.md)
- **项目贡献：** [开发者指南](docs/zh-CN/developer-guide.md) → [测试指南](docs/zh-CN/testing.md) → [贡献规范](docs/zh-CN/contributing-guide.md)
- **全部专题：** [中文文档](docs/zh-CN/README.md) · [双语文档索引](docs/README.md)

## 项目结构

```
CyberStrikeAI-Pro/
├── cmd/                 # Web 服务、MCP stdio 入口及辅助工具
├── internal/            # 智能体、MCP 核心、路由、C2（`internal/c2`）与执行器
├── web/                 # 页面模板、静态资源与前端源码
├── tools/               # YAML 工具目录（含 100+ 示例）
├── roles/               # 角色配置文件目录（含 12+ 预设安全测试角色）
├── skills/              # 智能体技能目录（SKILL.md + 可选文件；示例 cyberstrike-pi-demo）
├── agents/              # 多代理 Markdown（orchestrator.md + 子代理 *.md）
├── docs/                # 专题文档（部署、配置、安全、API、知识库、C2、WebShell 等）
├── images/              # 文档配图
├── config.example.yaml  # 配置模板
├── config.yaml          # 首次启动生成的本地配置
├── run.sh               # 启动脚本
└── README.md            # 项目中文说明
```

## 基础体验示例

```
扫描 192.168.1.1 的开放端口
对 192.168.1.1 做 80/443/22 重点扫描
检查 https://example.com/page?id=1 是否存在 SQL 注入
枚举 https://example.com 的隐藏目录与组件漏洞
获取 example.com 的子域并批量执行 nuclei
```

## 进阶剧本示例

```
加载侦察剧本：先 amass/subfinder，再对存活主机进行目录爆破。
挂载基于 Burp 的外部 MCP，完成认证流量回放并回传到攻击链。
将 5 MB 的 nuclei 报告压缩，汇总高危 CVE 并附到对话记录。
构建最新一次测试的攻击链，只导出风险 >= 高的节点列表。
```

## 上游项目与社区

CyberStrikeAI-Pro 基于 [Ed1s0nZ/CyberStrikeAI](https://github.com/Ed1s0nZ/CyberStrikeAI) 开发。以下为上游项目的相关信息。

### 404 星链计划

<img src="./images/404StarLinkLogo.png" alt="404 星链计划" width="30%">

CyberStrikeAI 现已加入 [404星链计划](https://github.com/knownsec/404StarLink)

### TCH 智能渗透测试优秀项目

<div align="left">
  <a href="https://zc.tencent.com/competition/competitionHackathon?code=cha004" target="_blank">
    <img src="./images/tch.png" alt="TCH 智能渗透测试优秀项目" width="30%">
  </a>
</div>

### 社区与支持


## 许可证

CyberStrikeAI-Pro 沿用上游项目的 [Apache 2.0 许可证](LICENSE)。

---

## ⚠️ 免责声明

**本工具仅供教育和授权测试使用！**

CyberStrikeAI-Pro 是一个专业的安全测试平台，旨在帮助安全研究人员、渗透测试人员和 IT 专业人员在**获得明确授权**的情况下进行安全评估和漏洞研究。

**使用本工具即表示您同意：**
- 仅在您拥有明确书面授权的系统上使用此工具
- 遵守所有适用的法律法规和道德准则
- 对任何未经授权的使用或滥用行为承担全部责任
- 不会将本工具用于任何非法或恶意目的

**开发者不对任何滥用行为负责！** 请确保您的使用符合当地法律法规，并获得目标系统所有者的明确授权。

安全问题报告与部署加固建议见 [SECURITY.md](SECURITY.md)。

---

欢迎在[问题反馈](https://github.com/TCLKS/CyberStrikeAI-Pro/issues)中提出建议，或通过[拉取请求](https://github.com/TCLKS/CyberStrikeAI-Pro/pulls)贡献改进。
