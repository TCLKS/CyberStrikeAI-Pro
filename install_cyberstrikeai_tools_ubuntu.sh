#!/usr/bin/env bash
# Ubuntu 22.04 / 24.04; root; amd64 / arm64.
# Installs the 12 tools in CyberStrikeAI's quick-start examples plus common extras.
# Does not install every optional service/integration declared in tools/*.yaml.
# Sources checked 2026-10-15: AIPentest/CyberStrikeAI and each upstream release.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
if [ "$(id -u)" -ne 0 ]; then echo '请在 root 终端执行。'; exit 1; fi
. /etc/os-release
if [ "${ID:-}" != ubuntu ]; then echo '此脚本仅适用于 Ubuntu。'; exit 1; fi
case "${VERSION_ID:-}" in 22.04|24.04) ;; *) echo '此脚本支持 Ubuntu 22.04 / 24.04。'; exit 1;; esac
case "$(uname -m)" in x86_64|aarch64) ;; *) echo '仅支持 amd64 / arm64。'; exit 1;; esac

CSAI_ROOT=/opt/cyberstrike-tools
CSAI_LOG="/root/cyberstrike-tools-$(date +%Y%m%d-%H%M%S).log"
mkdir -p "$CSAI_ROOT" /usr/local/bin || exit 1
exec > >(tee -a "$CSAI_LOG") 2>&1
FAILED=()
step() {
    local label="$1"; shift
    printf '\n>>> %s\n' "$label"
    if "$@"; then echo "[OK] $label"; else FAILED+=("$label"); echo "[FAIL] $label"; fi
}
apt_install() { apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 install -y --no-install-recommends "$@"; }

apt-get -o Acquire::Retries=3 update || exit 1
apt_install software-properties-common ca-certificates curl git unzip python3 || exit 1
add-apt-repository -y universe || exit 1
add-apt-repository -y multiverse || exit 1
apt-get -o Acquire::Retries=3 update || exit 1
apt_install python3-venv python3-dev build-essential libssl-dev libffi-dev \
    libpcap-dev libcurl4-openssl-dev libxml2-dev libxslt1-dev || exit 1

for pkg in nmap masscan sqlmap nikto hydra hashcat john binwalk \
    arp-scan nbtscan dnsenum dirb whatweb libimage-exiftool-perl gdb checksec \
    foremost steghide binutils xxd smbclient pocl-opencl-icd; do
    step "APT: $pkg" apt_install "$pkg"
done
if [ -d /usr/share/dirb/wordlists ] && [ ! -e /usr/share/wordlists/dirb ] && [ ! -L /usr/share/wordlists/dirb ]; then
    mkdir -p /usr/share/wordlists || exit 1
    ln -s /usr/share/dirb/wordlists /usr/share/wordlists/dirb || exit 1
fi

# Official release binaries, staged and checked before replacing a command.
step 'GitHub 官方二进制工具' python3 - <<'PY_RELEASES'
import hashlib, io, os, pathlib, platform, re, shutil, subprocess, sys, tarfile, tempfile, urllib.parse, zipfile
arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
machine = platform.machine()
failed = []
def fetch(url, destination=None):
    args = ['curl', '-fLsS', '--retry', '3', '--connect-timeout', '20', '--max-time', '600', url]
    if destination is not None:
        subprocess.run(args + ['-o', str(destination)], check=True)
    else:
        return subprocess.check_output(args)
def find_binary(data, name, depth=0):
    if depth > 3:
        raise RuntimeError('压缩包嵌套层数异常')
    stream = io.BytesIO(data)
    if zipfile.is_zipfile(stream):
        with zipfile.ZipFile(stream) as z:
            for n in z.namelist():
                if pathlib.PurePosixPath(n).name == name and not n.endswith('/'):
                    return z.read(n)
            nested = [z.read(n) for n in z.namelist() if n.endswith(('.tar.gz', '.tgz', '.zip'))]
    else:
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r:*') as t:
            for m in t.getmembers():
                if m.isfile() and pathlib.PurePosixPath(m.name).name == name:
                    return t.extractfile(m).read()
            nested = [t.extractfile(m).read() for m in t.getmembers()
                      if m.isfile() and m.name.endswith(('.tar.gz', '.tgz', '.zip'))]
    for blob in nested:
        try:
            return find_binary(blob, name, depth + 1)
        except (ValueError, RuntimeError, tarfile.TarError, zipfile.BadZipFile):
            pass
    raise RuntimeError('压缩包内未找到 ' + name)

items = [(n, 'projectdiscovery/' + n, 'zip') for n in
         ['nuclei', 'subfinder', 'httpx', 'naabu', 'katana', 'dnsx']]
items += [('ffuf', 'ffuf/ffuf', 'tar.gz'),
          ('gobuster', 'OJ/gobuster', 'gobuster'),
          ('feroxbuster', 'epi052/feroxbuster', 'ferox'),
          ('rustscan', 'RustScan/RustScan', 'rustscan')]
for name, repo, kind in items:
    try:
        url = subprocess.check_output(['curl', '-fLsS', '--retry', '3', '--connect-timeout', '20',
              '--max-time', '120', '-o', '/dev/null', '-w', '%{url_effective}',
              'https://github.com/' + repo + '/releases/latest'], text=True).strip()
        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname != 'github.com' or '/releases/tag/' not in parsed.path:
            raise RuntimeError('无法识别官方最新发布地址')
        tag = parsed.path.rsplit('/', 1)[-1]
        if not re.fullmatch(r'[A-Za-z0-9._-]+', tag):
            raise RuntimeError('发布版本格式异常')
        version = tag.removeprefix('v')
        base = url.rsplit('/tag/', 1)[0] + '/download/' + tag + '/'
        if kind == 'gobuster':
            gob_arch = 'x86_64' if arch == 'amd64' else 'arm64'
            asset = f'gobuster_Linux_{gob_arch}.tar.gz'
        elif kind == 'ferox':
            asset = machine + '-linux-feroxbuster.zip'
        elif kind == 'rustscan':
            asset = 'x86_64-linux-rustscan.tar.gz.zip' if arch == 'amd64' else 'aarch64-linux-rustscan.zip'
        else:
            asset = f'{name}_{version}_linux_{arch}.{kind}'
        print(f'下载 {name} {tag}: {asset}', flush=True)
        with tempfile.TemporaryDirectory(prefix='csai-tool-') as temporary:
            d = pathlib.Path(temporary)
            archive = d / asset
            fetch(base + asset, archive)
            data = archive.read_bytes()
            if kind in ('zip', 'tar.gz', 'gobuster'):
                checksum_name = {
                    'naabu': 'naabu-checksums.txt',
                    'katana': f'katana-{version}-checksums.txt',
                }.get(name, f'{name}_{version}_checksums.txt')
                sums = fetch(base + checksum_name).decode()
                expected = next((s.split()[0] for s in sums.splitlines()
                                 if len(s.split()) == 2 and s.split()[1].lstrip('*') == asset), None)
                if not expected or hashlib.sha256(data).hexdigest().lower() != expected.lower():
                    raise RuntimeError('SHA256 校验失败')
            binary = d / name
            binary.write_bytes(find_binary(data, name))
            binary.chmod(0o755)
            probe = subprocess.run([str(binary), '--help' if name in ('rustscan', 'feroxbuster') else '-h'],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45)
            if probe.returncode != 0:
                raise RuntimeError('启动检查失败: ' + probe.stdout.decode(errors='replace')[-800:])
            fd, staging = tempfile.mkstemp(prefix='.' + name + '-', dir='/usr/local/bin')
            os.close(fd)
            try:
                shutil.copyfile(binary, staging)
                os.chmod(staging, 0o755)
                os.replace(staging, '/usr/local/bin/' + name)
            finally:
                pathlib.Path(staging).unlink(missing_ok=True)
            print('[OK]', name, tag, flush=True)
    except Exception as exc:
        failed.append(name)
        print('[FAIL]', name, str(exc), flush=True)
print('官方二进制安装失败：' + (', '.join(failed) if failed else '无'), flush=True)
sys.exit(bool(failed))
PY_RELEASES

# Managed Python 3.12 and isolated tool environments; system Python is unchanged.
install_python_tools() {
    python3 -m venv "$CSAI_ROOT/bootstrap" || return
    "$CSAI_ROOT/bootstrap/bin/python" -m pip install --upgrade uv || return
    export UV_TOOL_DIR="$CSAI_ROOT/python-tools"
    export UV_TOOL_BIN_DIR=/usr/local/bin
    export UV_PYTHON_INSTALL_DIR="$CSAI_ROOT/python"
    "$CSAI_ROOT/bootstrap/bin/uv" python install 3.12 || return
    for pkg in dirsearch arjun wafw00f fierce ropper ROPGadget; do
        step "Python: $pkg" "$CSAI_ROOT/bootstrap/bin/uv" tool install \
            --python 3.12 --force --with 'setuptools<81' "$pkg"
    done
}
step 'Python 工具环境' install_python_tools
if command -v nuclei >/dev/null 2>&1; then
    step 'Nuclei 官方模板' timeout 900 nuclei -update-templates
else
    FAILED+=('Nuclei 官方模板：nuclei 未安装')
fi

printf '\n>>> 最终命令检查（日志中保留启动检查详情）\n'
for tool in nmap masscan sqlmap nikto gobuster ffuf hydra hashcat nuclei subfinder john binwalk \
    httpx naabu katana dnsx rustscan feroxbuster dirsearch arjun wafw00f fierce ropper ROPgadget \
    arp-scan nbtscan dnsenum dirb whatweb exiftool gdb checksec foremost steghide objdump strings xxd smbclient; do
    if path=$(command -v "$tool"); then
        printf '[FOUND] %-15s %s\n' "$tool" "$path"
    else
        printf '[MISSING] %s\n' "$tool"
        FAILED+=("命令缺失: $tool")
    fi
done
for tool in dirsearch arjun wafw00f fierce ropper ROPgadget; do
    step "启动检查: $tool" timeout 45 "$tool" --help
done
step '官方示例 12 项启动检查' python3 - <<'PY_PROBES'
import re, subprocess, sys
probes = [('nmap', '--version'), ('masscan', '--version'), ('sqlmap', '--version'),
          ('nikto', '-Version'), ('gobuster', '-h'), ('ffuf', '-V'), ('hydra', '-h'),
          ('hashcat', '--version'), ('nuclei', '-version'), ('subfinder', '-version'),
          ('john',), ('binwalk', '--help')]
failed = []
for args in probes:
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=45, text=True, errors='replace')
        allowed = (0, 255) if args[0] == 'hydra' else (0,)
        if args[0] == 'masscan' and re.search(r'^Masscan version \d', p.stdout, re.MULTILINE):
            allowed = (0, 1)
        if p.returncode not in allowed or not p.stdout.strip():
            raise RuntimeError(f'exit={p.returncode}: {p.stdout[-600:]}')
        print('[RUN OK]', args[0], p.stdout.strip().splitlines()[0])
    except Exception as exc:
        failed.append(args[0])
        print('[RUN FAIL]', args[0], exc)
sys.exit(bool(failed))
PY_PROBES
printf '\n日志：%s\n' "$CSAI_LOG"
if [ "${#FAILED[@]}" -gt 0 ]; then
    printf '以下步骤未完成，请保留日志排查：\n'
    printf '  - %s\n' "${FAILED[@]}"
    exit 1
fi
echo '本脚本列出的工具安装完成；这不代表 tools/ 内全部可选集成都已部署。'
