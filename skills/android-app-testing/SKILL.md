---
name: android-app-testing
description: >-
  Android 应用测试：先离线提取 APK 静态面（manifest 导出组件、权限、intent-filter/深度链接、网络与明文配置、用户 CA 信任、备份规则、元数据 Secret、原生库、框架），再在给定设备上验证运行时项（导出组件调用、Content Provider、深度链接、日志、存储、WebView 与流量）；TLS pinning/root 检测记录为观察到的控制而不是绕过。Use when testing Android APKs, exported components, deeplinks, storage, or mobile backend traffic.
metadata:
  version: "1.0.0"
  tags: [渗透测试, Android, 移动安全, ARTEX参考]
---

# Android 应用测试

## 适用范围与边界

对一个授权范围内的 Android APK 做静态面提取与设备侧验证。一个应用、一台设备；只测试任务声明的包名与设备。设备可能与其他任务共享：不清空日志、不改设置、不卸载/停止其他包、不重启设备（除非明确授权）。参考 ARTEX `android-surface` 与 `android-device` 设计，独立中文编写。

## 阶段 1：静态面提取（离线只读）

1. 取得 APK 后先计算 SHA-256 并记录构建信息；解包不执行包内代码。
2. 读取 `AndroidManifest.xml` 与 `res/xml`：
   - 包名、版本、min/target SDK、`debuggable`、`allowBackup`、`usesCleartextTraffic`、`networkSecurityConfig`、`sharedUserId`、`taskAffinity`、备份规则；
   - 权限（含自定义权限与 protectionLevel；`normal` 权限保护的组件任何应用可访问，`dangerous` 需用户授权）；
   - 组件：activity/activity-alias/service/receiver/provider 的 `exported` 显式值与有效值（有 intent-filter 的隐式导出）、权限、provider authorities 与读写权限、intent-filter 的 actions/categories/data（schemes/hosts/ports/paths）；标记 http/https VIEW+BROWSABLE 的 web_link 与 autoVerify（需设备 `pm get-app-links` 确认）；
   - FileProvider 路径（`<paths>` 各条目的 type/name/path，root-path 或空/./ 为宽路径）；
   - meta-data 中疑似密钥、端点、安全开关的值（凭据/带 userinfo 的 URL 只输出脱敏预览与哈希，不输出明文）；
   - 签名方案（v1/v2/v3/v3.1）、证书主题/签发者/SHA-256 与是否 debug 证书（仅记录存在性，不校验证书链）。
3. 扫描 assets/资源中的框架指纹（Flutter、React Native、Cordova、Capacitor、Xamarin、Unity、Hermes 字节码），据此决定优先审 JS bundle、`assets/www` 还是 `libapp.so`。
4. 列出：URLs、hosts（标记已知第三方 SDK/分析域名）、高置信度 Secret 模式（脱敏预览+哈希+来源文件）、native libs（路径/大小/SHA-256）、assets、明文/用户 CA 信任与证书 pin 配置、`insecure_config` 线索。
5. 范围纪律：只有落在声明域/IP 根内的 embedded URL 才可作为范围内的端点资产；第三方 SDK/范围外 host 仅作情报；不要给每个 host 自动加范围。

## 阶段 2：设备/模拟器运行时验证

先检查设备状态：`adb devices`、系统版本/SDK、构建类型（user/userdebug/eng）、ABI；确认安装的 APK SHA-256 与静态面记录一致。仅对本次创建的测试数据做状态修改。

逐项验证并记录命令与原始输出：

- **导出组件**：用 `am start`/`am startservice`/`am broadcast` 调用导出 activity/service/receiver；未导出组件需结合 `debuggable` 或 root 观察并标明行为主体。
- **深度链接与 intent extras**：向导出的 VIEW/BROWSABLE filter 发送 URL 与 extras，检查跳转、WebView 加载与参数处理。
- **Content Provider**：查询导出 provider 的 URI（`content query`）、检查读/写权限与 path 权限、FileProvider 宽路径穿越。
- **日志与存储**：`logcat` 中搜索 token、密码、PII；检查 `run-as`/可读目录与 SharedPreferences，凭据值输出前脱敏。
- **网络与 WebView**：确认明文流量是否被允许、用户 CA 是否被信任（debug-overrides 仅 debug 构建生效）；检查 WebView 的 JS 桥与加载 URL 白名单。
- 证据是“命令 + 逐字输出”；截图只作辅助。令牌、密码、手机号、卡号等在命令中先脱敏再引用；标记 `[digits]`、`[email]`、`abcd...` 视为仍可能是敏感值，不确定时记 `needs_follow_up`。
- **TLS pinning、root 检测、模拟器检测、完整性/反调试** 是应用控制：记录为观察到的控制并保留未完成项，不要 patch/重签 APK、不要 hook 结果或隐藏 root、不要改设备属性绕过。

## 交付

给出：APK 哈希与版本、静态面摘要（导出组件、权限、深度链接、网络配置、Secret 线索、框架）、设备与构建信息、每个运行时单元的验证命令/脱敏输出/结论、受阻或未验证项、范围外情报列表。

参考 ARTEX `skills/android-surface`、`skills/android-device`（AGPL-3.0，仅借鉴方法，独立中文改写）。来源见 `docs/third-party/artex/`。
