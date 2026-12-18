# Hashcat 常用规则

Hashcat 常用变形规则集，配合 top_passwords 使用。

```text
# aimy-skill hashcat 常用规则集（授权测试用）
# 用法: hashcat -a 0 -m <mode> hash.txt wordlists/top_passwords.txt -r wordlists/hashcat_common.rule
# 基础变形: 大小写、首尾数字/符号、常见 leet 替换
:
l
u
c
C
r
d
$1
$2
$0
$12
$123
$01
$!
$@
$#
$.
^1
^0
$1!
$2@
$3#
sa@
ss$
se3
so0
si1
st7
sb8
sg9
sa@ss$
so0
si1se3
$2020
$2021
$2022
$2023
$2024
$2025
$2026
$!@#
$123!
c$1
c$123
cu$1
l$123
u$123
```

整理自 aimy-skill 的 `wordlists/hashcat_common.rule`（MIT，Copyright (c) 2026 yangdada863）。原文件内容未改动，仅包入 Markdown。来源与许可见 `docs/third-party/aimy-skill/`。
