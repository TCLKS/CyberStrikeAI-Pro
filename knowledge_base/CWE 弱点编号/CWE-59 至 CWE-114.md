# MITRE CWE™ · CWE-59 至 CWE-114

按已确认的控制缺陷查弱点类型。编号不代表某个软件受影响。 按完整编号核对下列条目，未列出不等于编号无效。分类与说明取自同一快照；标有“……”的说明在上游快照中已截短。

## CWE-59 · Improper Link Resolution Before File Access

- 分类：Base · 状态：Draft
- 说明：The product attempts to access a file based on the filename, but it does not properly prevent that filename from identifying a link or shortcut that resolves to an unintended resource.
- 原文：https://cwe.mitre.org/data/definitions/59.html

## CWE-61 · UNIX Symbolic Link (Symlink) Following

- 分类：Compound · 状态：Incomplete
- 说明：The product, when opening a file or directory, does not sufficiently account for when the file is a symbolic link that resolves to a target outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.
- 原文：https://cwe.mitre.org/data/definitions/61.html

## CWE-62 · UNIX Hard Link

- 分类：Variant · 状态：Incomplete
- 说明：The product, when opening a file or directory, does not sufficiently account for when the name is associated with a hard link to a target that is outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.
- 原文：https://cwe.mitre.org/data/definitions/62.html

## CWE-64 · Windows Shortcut Following (.LNK)

- 分类：Variant · 状态：Incomplete
- 说明：The product, when opening a file or directory, does not sufficiently handle when the file is a Windows shortcut (.LNK) whose target is outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.
- 原文：https://cwe.mitre.org/data/definitions/64.html

## CWE-65 · Windows Hard Link

- 分类：Variant · 状态：Incomplete
- 说明：The product, when opening a file or directory, does not sufficiently handle when the name is associated with a hard link to a target that is outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.
- 原文：https://cwe.mitre.org/data/definitions/65.html

## CWE-66 · Improper Handling of File Names that Identify Virtual Resources

- 分类：Base · 状态：Draft
- 说明：The product does not handle or incorrectly handles a file name that identifies a virtual resource that is not directly specified within the directory that is associated with the file name.
- 原文：https://cwe.mitre.org/data/definitions/66.html

## CWE-67 · Improper Handling of Windows Device Names

- 分类：Variant · 状态：Incomplete
- 说明：The product constructs pathnames from user input, but it does not handle or incorrectly handles a pathname containing a Windows device name such as AUX or CON. This typically leads to denial of service or an information exposure when the application attempts to process the pathname as a regular fil……
- 原文：https://cwe.mitre.org/data/definitions/67.html

## CWE-69 · Improper Handling of Windows ::DATA Alternate Data Stream

- 分类：Variant · 状态：Incomplete
- 说明：The product does not properly prevent access to, or detect usage of, alternate data streams (ADS).
- 原文：https://cwe.mitre.org/data/definitions/69.html

## CWE-72 · Improper Handling of Apple HFS+ Alternate Data Stream Path

- 分类：Variant · 状态：Incomplete
- 说明：The product does not properly handle special paths that may identify the data or resource fork of a file on the HFS+ file system.
- 原文：https://cwe.mitre.org/data/definitions/72.html

## CWE-73 · External Control of File Name or Path

- 分类：Base · 状态：Draft
- 说明：The product allows user input to control or influence paths or file names that are used in filesystem operations.
- 原文：https://cwe.mitre.org/data/definitions/73.html

## CWE-74 · Improper Neutralization of Special Elements in Output Used by a Downstream Component

- 分类：Class · 状态：Incomplete
- 说明：The product constructs all or part of a command, data structure, or record using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify how it is parsed or interpreted when it is sent to a downstream component.
- 原文：https://cwe.mitre.org/data/definitions/74.html

## CWE-75 · Failure to Sanitize Special Elements into a Different Plane

- 分类：Class · 状态：Draft
- 说明：The product does not adequately filter user-controlled input for special elements with control implications.
- 原文：https://cwe.mitre.org/data/definitions/75.html

## CWE-76 · Improper Neutralization of Equivalent Special Elements

- 分类：Base · 状态：Draft
- 说明：The product correctly neutralizes certain special elements, but it improperly neutralizes equivalent special elements.
- 原文：https://cwe.mitre.org/data/definitions/76.html

## CWE-77 · Improper Neutralization of Special Elements used in a Command

- 分类：Class · 状态：Draft
- 说明：The product constructs all or part of a command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended command when it is sent to a downstream component.
- 原文：https://cwe.mitre.org/data/definitions/77.html

## CWE-78 · Improper Neutralization of Special Elements used in an OS Command

- 分类：Base · 状态：Stable
- 说明：The product constructs all or part of an OS command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command before it is sent to a downstream component.
- 原文：https://cwe.mitre.org/data/definitions/78.html

## CWE-79 · Improper Neutralization of Input During Web Page Generation

- 分类：Base · 状态：Stable
- 说明：The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.
- 原文：https://cwe.mitre.org/data/definitions/79.html

## CWE-80 · Improper Neutralization of Script-Related HTML Tags in a Web Page

- 分类：Variant · 状态：Incomplete
- 说明：The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special characters such as &lt;, &gt;, and & that could be interpreted as web-scripting elements when they are sent to a downstream component that processes web pages.
- 原文：https://cwe.mitre.org/data/definitions/80.html

## CWE-81 · Improper Neutralization of Script in an Error Message Web Page

- 分类：Variant · 状态：Incomplete
- 说明：The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special characters that could be interpreted as web-scripting elements when they are sent to an error page.
- 原文：https://cwe.mitre.org/data/definitions/81.html

## CWE-82 · Improper Neutralization of Script in Attributes of IMG Tags in a Web Page

- 分类：Variant · 状态：Incomplete
- 说明：The web application does not neutralize or incorrectly neutralizes scripting elements within attributes of HTML IMG tags, such as the src attribute.
- 原文：https://cwe.mitre.org/data/definitions/82.html

## CWE-83 · Improper Neutralization of Script in Attributes in a Web Page

- 分类：Variant · 状态：Draft
- 说明：The product does not neutralize or incorrectly neutralizes javascript: or other URIs from dangerous attributes within tags, such as onmouseover, onload, onerror, or style.
- 原文：https://cwe.mitre.org/data/definitions/83.html

## CWE-84 · Improper Neutralization of Encoded URI Schemes in a Web Page

- 分类：Variant · 状态：Draft
- 说明：The web application improperly neutralizes user-controlled input for executable script disguised with URI encodings.
- 原文：https://cwe.mitre.org/data/definitions/84.html

## CWE-85 · Doubled Character XSS Manipulations

- 分类：Variant · 状态：Draft
- 说明：The web application does not filter user-controlled input for executable script disguised using doubling of the involved characters.
- 原文：https://cwe.mitre.org/data/definitions/85.html

## CWE-86 · Improper Neutralization of Invalid Characters in Identifiers in Web Pages

- 分类：Variant · 状态：Draft
- 说明：The product does not neutralize or incorrectly neutralizes invalid characters or byte sequences in the middle of tag names, URI schemes, and other identifiers.
- 原文：https://cwe.mitre.org/data/definitions/86.html

## CWE-87 · Improper Neutralization of Alternate XSS Syntax

- 分类：Variant · 状态：Draft
- 说明：The product does not neutralize or incorrectly neutralizes user-controlled input for alternate script syntax.
- 原文：https://cwe.mitre.org/data/definitions/87.html

## CWE-88 · Improper Neutralization of Argument Delimiters in a Command

- 分类：Base · 状态：Draft
- 说明：The product constructs a string for a command to be executed by a separate component in another control sphere, but it does not properly delimit the intended arguments, options, or switches within that command string.
- 原文：https://cwe.mitre.org/data/definitions/88.html

## CWE-89 · Improper Neutralization of Special Elements used in an SQL Command

- 分类：Base · 状态：Stable
- 说明：The product constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component. Without sufficient removal……
- 原文：https://cwe.mitre.org/data/definitions/89.html

## CWE-90 · Improper Neutralization of Special Elements used in an LDAP Query

- 分类：Base · 状态：Draft
- 说明：The product constructs all or part of an LDAP query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended LDAP query when it is sent to a downstream component.
- 原文：https://cwe.mitre.org/data/definitions/90.html

## CWE-91 · XML Injection

- 分类：Base · 状态：Draft
- 说明：The product does not properly neutralize special elements that are used in XML, allowing attackers to modify the syntax, content, or commands of the XML before it is processed by an end system.
- 原文：https://cwe.mitre.org/data/definitions/91.html

## CWE-93 · Improper Neutralization of CRLF Sequences

- 分类：Base · 状态：Draft
- 说明：The product uses CRLF (carriage return line feeds) as a special element, e.g. to separate lines or records, but it does not neutralize or incorrectly neutralizes CRLF sequences from inputs.
- 原文：https://cwe.mitre.org/data/definitions/93.html

## CWE-94 · Improper Control of Generation of Code

- 分类：Base · 状态：Draft
- 说明：The product constructs all or part of a code segment using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the syntax or behavior of the intended code segment.
- 原文：https://cwe.mitre.org/data/definitions/94.html

## CWE-95 · Improper Neutralization of Directives in Dynamically Evaluated Code

- 分类：Variant · 状态：Incomplete
- 说明：The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before using the input in a dynamic evaluation call (e.g. eval).
- 原文：https://cwe.mitre.org/data/definitions/95.html

## CWE-96 · Improper Neutralization of Directives in Statically Saved Code

- 分类：Base · 状态：Draft
- 说明：The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before inserting the input into an executable resource, such as a library, configuration file, or template.
- 原文：https://cwe.mitre.org/data/definitions/96.html

## CWE-97 · Improper Neutralization of Server-Side Includes (SSI) Within a Web Page

- 分类：Variant · 状态：Draft
- 说明：The product generates a web page, but does not neutralize or incorrectly neutralizes user-controllable input that could be interpreted as a server-side include (SSI) directive.
- 原文：https://cwe.mitre.org/data/definitions/97.html

## CWE-98 · Improper Control of Filename for Include/Require Statement in PHP Program

- 分类：Variant · 状态：Draft
- 说明：The PHP application receives input from an upstream component, but it does not restrict or incorrectly restricts the input before its usage in require, include, or similar functions.
- 原文：https://cwe.mitre.org/data/definitions/98.html

## CWE-99 · Improper Control of Resource Identifiers

- 分类：Class · 状态：Draft
- 说明：The product receives input from an upstream component, but it does not restrict or incorrectly restricts the input before it is used as an identifier for a resource that may be outside the intended control sphere.
- 原文：https://cwe.mitre.org/data/definitions/99.html

## CWE-102 · Struts: Duplicate Validation Forms

- 分类：Variant · 状态：Incomplete
- 说明：The product uses multiple Struts validation forms with the same name.
- 原文：https://cwe.mitre.org/data/definitions/102.html

## CWE-103 · Struts: Incomplete validate() Method Definition

- 分类：Variant · 状态：Draft
- 说明：The product has a validator form that either does not define a validate() method, or defines a validate() method but does not call super.validate().
- 原文：https://cwe.mitre.org/data/definitions/103.html

## CWE-104 · Struts: Form Bean Does Not Extend Validation Class

- 分类：Variant · 状态：Draft
- 说明：If a form bean does not extend an ActionForm subclass of the Validator framework, it can expose the application to other weaknesses related to insufficient input validation.
- 原文：https://cwe.mitre.org/data/definitions/104.html

## CWE-105 · Struts: Form Field Without Validator

- 分类：Variant · 状态：Draft
- 说明：The product has a form field that is not validated by a corresponding validation form, which can introduce other weaknesses related to insufficient input validation.
- 原文：https://cwe.mitre.org/data/definitions/105.html

## CWE-106 · Struts: Plug-in Framework not in Use

- 分类：Variant · 状态：Draft
- 说明：When an application does not use an input validation framework such as the Struts Validator, there is a greater risk of introducing weaknesses related to insufficient input validation.
- 原文：https://cwe.mitre.org/data/definitions/106.html

## CWE-107 · Struts: Unused Validation Form

- 分类：Variant · 状态：Draft
- 说明：An unused validation form indicates that validation logic is not up-to-date.
- 原文：https://cwe.mitre.org/data/definitions/107.html

## CWE-108 · Struts: Unvalidated Action Form

- 分类：Variant · 状态：Incomplete
- 说明：The product contains a Struts Action Form that does not have a corresponding validation form.
- 原文：https://cwe.mitre.org/data/definitions/108.html

## CWE-109 · Struts: Validator Turned Off

- 分类：Variant · 状态：Draft
- 说明：Automatic filtering via a Struts bean has been turned off, which disables the Struts Validator and custom validation logic. This exposes the application to other weaknesses related to insufficient input validation.
- 原文：https://cwe.mitre.org/data/definitions/109.html

## CWE-110 · Struts: Validator Without Form Field

- 分类：Variant · 状态：Draft
- 说明：Validation fields that do not appear in forms they are associated with indicate that the validation logic is out of date.
- 原文：https://cwe.mitre.org/data/definitions/110.html

## CWE-111 · Direct Use of Unsafe JNI

- 分类：Variant · 状态：Draft
- 说明：When a Java application uses the Java Native Interface (JNI) to call code written in another programming language, it can expose the application to weaknesses in that code, even if those weaknesses cannot occur in Java.
- 原文：https://cwe.mitre.org/data/definitions/111.html

## CWE-112 · Missing XML Validation

- 分类：Base · 状态：Draft
- 说明：The product accepts XML from an untrusted source but does not validate the XML against the proper schema.
- 原文：https://cwe.mitre.org/data/definitions/112.html

## CWE-113 · Improper Neutralization of CRLF Sequences in HTTP Headers

- 分类：Variant · 状态：Incomplete
- 说明：The product receives data from an HTTP agent/component (e.g., web server, proxy, browser, etc.), but it does not neutralize or incorrectly neutralizes CR and LF characters before the data is included in outgoing HTTP headers.
- 原文：https://cwe.mitre.org/data/definitions/113.html

## CWE-114 · Process Control

- 分类：Class · 状态：Incomplete
- 说明：Executing commands or loading libraries from an untrusted source or in an untrusted environment can cause an application to execute malicious commands (and payloads) on behalf of an attacker.
- 原文：https://cwe.mitre.org/data/definitions/114.html

取自 ARTEX 整理的 2026-11-24 数据快照。Copyright © 2006-2026, The MITRE Corporation. 适用 CWE 使用条款，见 CWE-TERMS.txt。 来源与许可文件位于 `docs/third-party/assessment-review/`。
