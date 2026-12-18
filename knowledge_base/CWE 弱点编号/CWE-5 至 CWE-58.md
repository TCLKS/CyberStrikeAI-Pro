# MITRE CWE™ · CWE-5 至 CWE-58

按已确认的控制缺陷查弱点类型。编号不代表某个软件受影响。 按完整编号核对下列条目，未列出不等于编号无效。分类与说明取自同一快照；标有“……”的说明在上游快照中已截短。

## CWE-5 · J2EE Misconfiguration: Data Transmission Without Encryption

- 分类：Variant · 状态：Draft
- 说明：The product uses J2EE with a configuration that transmits data without encryption.
- 原文：https://cwe.mitre.org/data/definitions/5.html

## CWE-6 · J2EE Misconfiguration: Insufficient Session-ID Length

- 分类：Variant · 状态：Incomplete
- 说明：The J2EE application is configured to use an insufficient session ID length.
- 原文：https://cwe.mitre.org/data/definitions/6.html

## CWE-7 · J2EE Misconfiguration: Missing Custom Error Page

- 分类：Variant · 状态：Incomplete
- 说明：The product has a J2EE component that does not have a custom error page.
- 原文：https://cwe.mitre.org/data/definitions/7.html

## CWE-8 · J2EE Misconfiguration: Entity Bean Declared Remote

- 分类：Variant · 状态：Incomplete
- 说明：The J2EE application exposes a remote interface for an entity bean, but it also exposes methods that get or set the bean's data.
- 原文：https://cwe.mitre.org/data/definitions/8.html

## CWE-9 · J2EE Misconfiguration: Weak Access Permissions for EJB Methods

- 分类：Variant · 状态：Draft
- 说明：If elevated access rights are assigned to EJB methods, then an attacker can take advantage of the permissions to exploit the product.
- 原文：https://cwe.mitre.org/data/definitions/9.html

## CWE-11 · ASP.NET Misconfiguration: Creating Debug Binary

- 分类：Variant · 状态：Draft
- 说明：The product has an ASP .NET component that contains a debug binary.
- 原文：https://cwe.mitre.org/data/definitions/11.html

## CWE-12 · ASP.NET Misconfiguration: Missing Custom Error Page

- 分类：Variant · 状态：Draft
- 说明：An ASP .NET application must enable custom error pages in order to prevent attackers from mining information from the framework's built-in responses.
- 原文：https://cwe.mitre.org/data/definitions/12.html

## CWE-13 · ASP.NET Misconfiguration: Password in Configuration File

- 分类：Variant · 状态：Draft
- 说明：Storing a plaintext password in a configuration file allows anyone who can read the file access to the password-protected resource making them an easy target for attackers.
- 原文：https://cwe.mitre.org/data/definitions/13.html

## CWE-14 · Compiler Removal of Code to Clear Buffers

- 分类：Variant · 状态：Draft
- 说明：Sensitive memory is cleared according to the source code, but compiler optimizations leave the memory untouched when it is not read from again, aka dead store removal.
- 原文：https://cwe.mitre.org/data/definitions/14.html

## CWE-15 · External Control of System or Configuration Setting

- 分类：Base · 状态：Incomplete
- 说明：One or more system settings or configuration elements can be externally controlled by a user.
- 原文：https://cwe.mitre.org/data/definitions/15.html

## CWE-20 · Improper Input Validation

- 分类：Class · 状态：Stable
- 说明：The product receives input or data, but it does not validate or incorrectly validates that the input has the properties that are required to process the data safely and correctly.
- 原文：https://cwe.mitre.org/data/definitions/20.html

## CWE-22 · Improper Limitation of a Pathname to a Restricted Directory

- 分类：Base · 状态：Stable
- 说明：The product uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the product does not properly neutralize special elements within the pathname that can cause the pathname to resolve to a location t……
- 原文：https://cwe.mitre.org/data/definitions/22.html

## CWE-23 · Relative Path Traversal

- 分类：Base · 状态：Draft
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize sequences such as .. that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/23.html

## CWE-24 · Path Traversal: '../filedir'

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize ../ sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/24.html

## CWE-25 · Path Traversal: '/../filedir'

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize /../ sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/25.html

## CWE-26 · Path Traversal: '/dir/../filename'

- 分类：Variant · 状态：Draft
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize /dir/../filename sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/26.html

## CWE-27 · Path Traversal: 'dir/../../filename'

- 分类：Variant · 状态：Draft
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize multiple internal ../ sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/27.html

## CWE-28 · Path Traversal: '..filedir'

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize .. sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/28.html

## CWE-29 · Path Traversal: '..filename'

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '..filename' (leading backslash dot dot) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/29.html

## CWE-30 · Path Traversal: 'dir..filename'

- 分类：Variant · 状态：Draft
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize 'dir..filename' (leading backslash dot dot) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/30.html

## CWE-31 · Path Traversal: 'dir....filename'

- 分类：Variant · 状态：Draft
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize 'dir....filename' (multiple internal backslash dot dot) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/31.html

## CWE-32 · Path Traversal: '...' (Triple Dot)

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '...' (triple dot) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/32.html

## CWE-33 · Path Traversal: '....' (Multiple Dot)

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '....' (multiple dot) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/33.html

## CWE-34 · Path Traversal: '....//'

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '....//' (doubled dot dot slash) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/34.html

## CWE-35 · Path Traversal: '.../...//'

- 分类：Variant · 状态：Incomplete
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '.../...//' (doubled triple dot slash) sequences that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/35.html

## CWE-36 · Absolute Path Traversal

- 分类：Base · 状态：Draft
- 说明：The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize absolute path sequences such as /abs/path that can resolve to a location that is outside of that directory.
- 原文：https://cwe.mitre.org/data/definitions/36.html

## CWE-37 · Path Traversal: '/absolute/pathname/here'

- 分类：Variant · 状态：Draft
- 说明：The product accepts input in the form of a slash absolute path ('/absolute/pathname/here') without appropriate neutralization.
- 原文：https://cwe.mitre.org/data/definitions/37.html

## CWE-38 · Path Traversal: 'absolutepathnamehere'

- 分类：Variant · 状态：Draft
- 说明：The product accepts input in the form of a backslash absolute path ('absolutepathnamehere') without appropriate neutralization.
- 原文：https://cwe.mitre.org/data/definitions/38.html

## CWE-39 · Path Traversal: 'C:dirname'

- 分类：Variant · 状态：Draft
- 说明：The product accepts input that contains a drive letter or Windows volume letter ('C:dirname') that potentially redirects access to an unintended location or arbitrary file.
- 原文：https://cwe.mitre.org/data/definitions/39.html

## CWE-40 · Path Traversal: 'UNCsharename' (Windows UNC Share)

- 分类：Variant · 状态：Draft
- 说明：The product accepts input that identifies a Windows UNC share ('UNCsharename') that potentially redirects access to an unintended location or arbitrary file.
- 原文：https://cwe.mitre.org/data/definitions/40.html

## CWE-41 · Improper Resolution of Path Equivalence

- 分类：Base · 状态：Incomplete
- 说明：The product is vulnerable to file system contents disclosure through path equivalence. Path equivalence involves the use of special characters in file and directory names. The associated manipulations are intended to generate multiple names for the same object.
- 原文：https://cwe.mitre.org/data/definitions/41.html

## CWE-42 · Path Equivalence: 'filename.' (Trailing Dot)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of trailing dot ('filedir.') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/42.html

## CWE-43 · Path Equivalence: 'filename....' (Multiple Trailing Dot)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of multiple trailing dot ('filedir....') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/43.html

## CWE-44 · Path Equivalence: 'file.name' (Internal Dot)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of internal dot ('file.ordir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/44.html

## CWE-45 · Path Equivalence: 'file...name' (Multiple Internal Dot)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of multiple internal dot ('file...dir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/45.html

## CWE-46 · Path Equivalence: 'filename ' (Trailing Space)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of trailing space ('filedir ') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/46.html

## CWE-47 · Path Equivalence: ' filename' (Leading Space)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of leading space (' filedir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/47.html

## CWE-48 · Path Equivalence: 'file name' (Internal Whitespace)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of internal space ('file(SPACE)name') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/48.html

## CWE-49 · Path Equivalence: 'filename/' (Trailing Slash)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of trailing slash ('filedir/') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/49.html

## CWE-50 · Path Equivalence: '//multiple/leading/slash'

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of multiple leading slash ('//multiple/leading/slash') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/50.html

## CWE-51 · Path Equivalence: '/multiple//internal/slash'

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of multiple internal slash ('/multiple//internal/slash/') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/51.html

## CWE-52 · Path Equivalence: '/multiple/trailing/slash//'

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of multiple trailing slash ('/multiple/trailing/slash//') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/52.html

## CWE-53 · Path Equivalence: 'multipleinternalbackslash'

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of multiple internal backslash ('multipletrailingslash') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/53.html

## CWE-54 · Path Equivalence: 'filedir' (Trailing Backslash)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of trailing backslash ('filedir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/54.html

## CWE-55 · Path Equivalence: '/./' (Single Dot Directory)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of single dot directory exploit ('/./') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/55.html

## CWE-56 · Path Equivalence: 'filedir*' (Wildcard)

- 分类：Variant · 状态：Incomplete
- 说明：The product accepts path input in the form of asterisk wildcard ('filedir*') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.
- 原文：https://cwe.mitre.org/data/definitions/56.html

## CWE-57 · Path Equivalence: 'fakedir/../realdir/filename'

- 分类：Variant · 状态：Incomplete
- 说明：The product contains protection mechanisms to restrict access to 'realdir/filename', but it constructs pathnames using external input in the form of 'fakedir/../realdir/filename' that are not handled by those mechanisms. This allows attackers to perform unauthorized actions against the targeted fil……
- 原文：https://cwe.mitre.org/data/definitions/57.html

## CWE-58 · Path Equivalence: Windows 8.3 Filename

- 分类：Variant · 状态：Incomplete
- 说明：The product contains a protection mechanism that restricts access to a long filename on a Windows operating system, but it does not properly restrict access to the equivalent short 8.3 filename.
- 原文：https://cwe.mitre.org/data/definitions/58.html

取自 ARTEX 整理的 2026-11-24 数据快照。Copyright © 2006-2026, The MITRE Corporation. 适用 CWE 使用条款，见 CWE-TERMS.txt。 来源与许可文件位于 `docs/third-party/assessment-review/`。
