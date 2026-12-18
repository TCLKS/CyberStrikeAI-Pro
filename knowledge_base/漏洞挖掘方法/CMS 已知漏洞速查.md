# CMS 已知漏洞速查

适用：识别出特定 CMS 后，先核对版本与检测特征，再围绕已知漏洞做定向验证。下表整理自 aimy-skill 的 CMS 漏洞数据快照，仅作测试线索，不代表目标一定受影响；每条结论仍需在当前版本上实测确认。

## 74cms（骑士人才招聘系统，PHP/ThinkPHP）

### 检测特征

- `/plus/` 目录结构或 `/plus/ajax_user.php`（v3.x / v3.6）。
- `/Application/`、`/data/` 目录（v4.x / v4.2.3）。
- `/Application/Common/Conf/` 配置目录（v4.x）。
- `/index/safe/index.html`（v5.x / v5.0.1）。

### 按版本列出的已知问题

| 版本 | 类型 | 入口与参数 | 说明 | 条件 |
| --- | --- | --- | --- | --- |
| v3.6 / v3.x | sqli | `POST /plus/ajax_user.php` · `username` · `act=get_pass_check` | 布尔盲注：`username=a'or <cond> and '1'='1`，布尔差分确认 | 无需登录，前台可触发 |
| v3.x（老版本） | xxe | 未列明 | XXE 二次注入（2016-03-29 及之前版本） | 老版本 |
| v4.2.3 | lfi | `GET /index.php?m=&c=members&a=register` | 注册头像路径穿越：Cookie `members_bind_info[temp_avatar]=../../../../Application/Common/Conf/db.php`，可读数据库配置 | 需注册测试账号 |
| v4.2.3 | lfi | 未列明 | 前台任意文件下载 | 需确认端点 |
| v4.x | ssti | `GET /index.php?m=&c=M&a=index` · `type` | `type` 参数拼入模板引擎，可注入模板语法 | 前台可触发 |
| v5.0.1 | sqli | `GET /index.php?m=&c=AjaxPersonal&a=company_focus` · `company_id` | 数组参数 `updatexml` 报错注入 | 需登录且开启 debug |
| v5.0.1 | rce | `GET /index.php?m=Admin&c=config&a=edit` · `site_domain` | 写入配置后可二次利用导致 RCE | 需后台权限 |
| v5.0.1 | csrf | 后台管理功能 | 后台 CSRF（CVE-2019-11374） | 需后台 |
| v5.x | rce | `GET /index.php?m=home&a=assign_resume_tpl` · `type` | 简历模板文件包含，配合上传可 getshell | 需注册用户 |
| v5.x | rce | `GET /index.php?m=home&c=m&a=index` · `type` | 上传 `word_resume` 路径可控，可 getshell | 需注册用户 |

### 通用线索

- 前台 `type` 参数模板注入（多版本）：`c=M&a=index` 的 `type` 参数拼入模板。
- 任意文件下载（CVE-2022-26271 类）：`/index/download/index` 的 `url` 参数路径穿越（特定版本）。

## QSCMS 招聘系统

- 指纹：响应头 `X-Powered-By: QSCMS`。数据快照中没有列出该 CMS 的版本漏洞条目，先做指纹与功能面枚举。

## 使用边界

- 上表仅为已知问题线索；把版本判断、入口可达与实测复现分别记录。
- 文件读取只取配置文件或特征行作为证明，不导出数据库内容；利用链需保留每一步请求与响应。
- 来源数据可能过时或不完整，发现新版本或新入口时按实际测试结果更新。

整理自 aimy-skill 的 `data/cms_vulns.json`（MIT，Copyright (c) 2026 yangdada863）。来源与许可见 `docs/third-party/aimy-skill/`。
