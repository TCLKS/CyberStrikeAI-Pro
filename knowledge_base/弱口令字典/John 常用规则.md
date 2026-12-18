# John 常用规则

John the Ripper 自定义规则集，配合 top_passwords 使用。

```ini
# aimy-skill john 常用规则集（授权测试用）
# 用法: john --wordlist=wordlists/top_passwords.txt --rules=aimy hashes.txt
[List.Rules:aimy]
:
l
u
c
r
d
$[0-9]
$[0-9]$[0-9]
$[0-9]$[0-9]$[0-9]
$1
$12
$123
$!
$@
$#
$.
$1!
$2@
^[0-9]
^1
sa@
ss$
se3
so0
si1
st7
sa@ss$
si1se3
$2$0$2$4
```

整理自 aimy-skill 的 `wordlists/john_custom.conf`（MIT，Copyright (c) 2026 yangdada863）。原文件内容未改动，仅包入 Markdown。来源与许可见 `docs/third-party/aimy-skill/`。
