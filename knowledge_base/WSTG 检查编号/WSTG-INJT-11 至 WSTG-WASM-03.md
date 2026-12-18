# OWASP WSTG · WSTG-INJT-11 至 WSTG-WASM-03

仅用于核对报告引用的检查项与版本。出现编号不能证明此项已检查或通过。 按完整编号核对下列条目，未列出不等于编号无效。分类与说明取自同一快照；标有“……”的说明在上游快照中已截短。

## WSTG-INJT-11 · Command Injection

- 分组：Injection
- 说明：Identify and assess command injection points. Bypass special characters and OS commands filter.
- 原文：https://wstg.owasp.org/latest/11-Injection/11-Command_Injection

## WSTG-INJT-12 · Format String Injection

- 分组：Injection
- 说明：Assess whether injecting format string conversion specifiers into user-controlled fields causes undesired behavior from the application.
- 原文：https://wstg.owasp.org/latest/11-Injection/12-Format_String_Injection

## WSTG-INJT-13 · Incubated Vulnerability

- 分组：Injection
- 说明：Identify injections that are stored and require a recall step to the stored injection. Understand how a recall step could occur. Set listeners or activate the recall step if possible.
- 原文：https://wstg.owasp.org/latest/11-Injection/13-Incubated_Vulnerability

## WSTG-INJT-14 · HTTP Response Splitting

- 分组：Injection
- 说明：Identify user-controlled input that is reflected into HTTP response headers. Assess whether CR ('\r') and LF ('\n') characters can be injected into response headers. Determine the potential impact of successful HTTP Response Splitting attacks, such as cache poisoning or client-side exploitation.
- 原文：https://wstg.owasp.org/latest/11-Injection/14-HTTP_Response_Splitting

## WSTG-INJT-15 · HTTP Request Smuggling

- 分组：Injection
- 说明：Identify request boundary inconsistencies between frontend and backend components Detect classic CL/TE desynchronization vulnerabilities Evaluate protocol translation logic (HTTP/2 → HTTP/1.1) Assess H2C upgrade handling and downgrade safety Identify endpoints that ignore the request body (CL.0) and whether a browser can be made to desynchronize its own connection Confirm backend request queue po……
- 原文：https://wstg.owasp.org/latest/11-Injection/15-HTTP_Request_Smuggling

## WSTG-INJT-16 · Host Header Injection

- 分组：Injection
- 说明：Assess if the Host header is being parsed dynamically in the application. Bypass security controls that rely on the header.
- 原文：https://wstg.owasp.org/latest/11-Injection/16-Host_Header_Injection

## WSTG-INJT-17 · Server-side Template Injection

- 分组：Injection
- 说明：Detect template injection vulnerability points. Identify the templating engine. Build the exploit.
- 原文：https://wstg.owasp.org/latest/11-Injection/17-Server-side_Template_Injection

## WSTG-INJT-18 · Server-Side Request Forgery

- 分组：Injection
- 说明：Identify SSRF injection points. Test if the injection points are exploitable. Asses the severity of the vulnerability.
- 原文：https://wstg.owasp.org/latest/11-Injection/18-Server-Side_Request_Forgery

## WSTG-INJT-19 · Mass Assignment

- 分组：Injection
- 说明：Identify requests that modify objects Assess if it is possible to modify fields never intended to be modified from outside
- 原文：https://wstg.owasp.org/latest/11-Injection/19-Mass_Assignment

## WSTG-INJT-20 · CSV Injection

- 分组：Injection
- 说明：Identify CSV/spreadsheet export features that include untrusted input. Verify whether attacker-controlled values are interpreted as formulas when the export is opened in common spreadsheet applications. Check whether separator/quote injection can move a dangerous prefix to the start of a cell. Validate whether mitigations remain effective in Microsoft Excel after saving and re-opening the CSV. As……
- 原文：https://wstg.owasp.org/latest/11-Injection/20-CSV_Injection

## WSTG-INJT-21 · Prototype Pollution

- 分组：Injection
- 说明：Identify functions and libraries that recursively merge, clone, or assign user-controlled properties. Determine whether user input can reach and modify 'Object.prototype'. Identify gadgets that turn prototype pollution into a concrete impact.
- 原文：https://wstg.owasp.org/latest/11-Injection/21-Prototype_Pollution

## WSTG-INJT-22 · Insecure Deserialization

- 分组：Injection
- 说明：Identify entry points where the application accepts serialized objects from untrusted urces (for example, HTTP headers, parameters, or cookies). Determine the serialization format used by the application. Assess whether serialized input is validated or restricted prior to deserialization. Evaluate whether manipulation of serialized data leads to unsafe behavior or security pact.
- 原文：https://wstg.owasp.org/latest/11-Injection/22-Insecure_Deserialization

## WSTG-INJT-23 · Server-side URL Redirect

- 分组：Injection
- 说明：Identify request parameters, path segments and headers that control a redirect or forward. Assess whether the validation of redirect targets can be bypassed to reach an external site. Assess whether a redirect can be used to run script, or chained with OAuth, SSO or SSRF.
- 原文：https://wstg.owasp.org/latest/11-Injection/23-Server-side_URL_Redirect

## WSTG-INJT-24 · Unicode Normalization and Case Mapping

- 分组：Injection
- 说明：Identify where the application normalizes or changes the case of input. Determine whether validation, filtering or length checks run before that transformation. Assess whether the transformation can be used to bypass filters for injection, path traversal or length limits.
- 原文：https://wstg.owasp.org/latest/11-Injection/24-Unicode_Normalization_and_Case_Mapping

## WSTG-INJT-25 · JSON Parser Differentials

- 分组：Injection
- 说明：Identify places where the same JSON document is parsed by more than one component. Determine whether those components disagree on duplicate keys, key matching, invalid characters, non-standard syntax, numbers or trailing data. Assess whether a disagreement lets a request pass a check with one value and be processed with another.
- 原文：https://wstg.owasp.org/latest/11-Injection/25-JSON_Parser_Differentials

## WSTG-INJT-26 · Server-side Document Rendering Injection

- 分组：Injection
- 说明：Identify features that render user-controlled content into documents or images on the server. Identify the rendering engine and determine whether it processes HTML, CSS, JavaScript, external resources or style sheets supplied by the user. Assess whether the renderer can be used to read local files, reach internal services or run code.
- 原文：https://wstg.owasp.org/latest/11-Injection/26-Server-side_Document_Rendering_Injection

## WSTG-INJT-27 · Regular Expression Denial of Service

- 分组：Injection
- 说明：Identify inputs that are validated or processed with regular expressions. Determine whether any of those regular expressions take super-linear time on crafted input. Determine whether users can supply their own regular expressions and whether those are run with any limits.
- 原文：https://wstg.owasp.org/latest/11-Injection/27-Regular_Expression_Denial_of_Service

## WSTG-SESS-01 · Session Management Schema

- 分组：Session Management
- 说明：Gather session tokens, for the same user and for different users where possible. Analyze and ensure that enough randomness exists to stop session forging attacks. Modify cookies that are not signed and contain information that can be manipulated.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/01-Session_Management_Schema

## WSTG-SESS-02 · Cookies Attributes

- 分组：Session Management
- 说明：Ensure that the proper security configuration is set for cookies.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/02-Cookies_Attributes

## WSTG-SESS-03 · Session Fixation

- 分组：Session Management
- 说明：Analyze the authentication mechanism and its flow. Force cookies and assess the impact.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/03-Session_Fixation

## WSTG-SESS-04 · Exposed Session Variables

- 分组：Session Management
- 说明：Ensure that proper encryption is implemented. Review the caching configuration. Assess the channel and methods' security.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/04-Exposed_Session_Variables

## WSTG-SESS-05 · Cross Site Request Forgery

- 分组：Session Management
- 说明：Determine whether it is possible to initiate requests on a user's behalf that are not initiated by the user.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/05-Cross_Site_Request_Forgery

## WSTG-SESS-06 · Logout Functionality

- 分组：Session Management
- 说明：Assess the logout UI. Verify that the session is properly terminated server-side after logout.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/06-Logout_Functionality

## WSTG-SESS-07 · Session Timeout

- 分组：Session Management
- 说明：Validate that an idle timeout exists and is enforced server-side. Validate that an absolute timeout limits the total lifetime of a session.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/07-Session_Timeout

## WSTG-SESS-08 · Session Puzzling

- 分组：Session Management
- 说明：Identify all session variables. Break the logical flow of session generation.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/08-Session_Puzzling

## WSTG-SESS-09 · Session Hijacking

- 分组：Session Management
- 说明：Identify vulnerable session cookies. Hijack vulnerable cookies and assess the risk level.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/09-Session_Hijacking

## WSTG-SESS-10 · JSON Web Tokens

- 分组：Session Management
- 说明：Determine whether the JWTs expose sensitive information. Determine whether the JWTs can be tampered with or modified.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/10-JSON_Web_Tokens

## WSTG-SESS-11 · Concurrent Sessions

- 分组：Session Management
- 说明：Evaluate the application's session management by assessing the handling of multiple active sessions for a single user account.
- 原文：https://wstg.owasp.org/latest/10-Session_Management/11-Concurrent_Sessions

## WSTG-WASM-01 · WebAssembly Reconnaissance

- 分组：WebAssembly Testing
- 说明：Find all WebAssembly modules loaded by the target application, including those not named '.wasm', compressed, lazy-loaded, loaded through 'fetch', and manual instantiation, or embedded in JavaScript. Identify the compiler toolchain and source language (e.g., C/C++, Rust, Go, .NET) from section metadata, imports, exports, and glue code. Detect exposed debugging artifacts: source maps, DWARF inform……
- 原文：https://wstg.owasp.org/latest/17-WebAssembly_Testing/01-WebAssembly_Reconnaissance

## WSTG-WASM-02 · WebAssembly Static Analysis

- 分组：WebAssembly Testing
- 说明：Identify the module format and enumerate its sections. Inspect imports, exports, types, functions, tables, memory, globals, element segments, code, and data. Convert the binary into readable representations such as WAT, pseudo-code, disassembly, or JavaScript. Map data-segment offsets and inspect retained debug or compiler metadata in depth. Use a controlled modification of a test copy to check w……
- 原文：https://wstg.owasp.org/latest/17-WebAssembly_Testing/02-WebAssembly_Static_Analysis

## WSTG-WASM-03 · WebAssembly Dynamic Analysis

- 分组：WebAssembly Testing
- 说明：Intercept the module loading pipeline ('WebAssembly.instantiate', 'WebAssembly.instantiateStreaming', and 'new WebAssembly.Instance') to capture references to active instances and memory segments. Capture and log bidirectional function calls, arguments, memory pointers, and return values crossing the JS/Wasm boundary without violating runtime proxy invariants. Dereference numeric memory pointers……
- 原文：https://wstg.owasp.org/latest/17-WebAssembly_Testing/03-WebAssembly_Dynamic_Analysis

取自 ARTEX 整理的 2026-11-24 数据快照。© OWASP Foundation. 本页按 CC BY-SA 4.0 共享。保留编号、原名、分类、截短说明与原文链接，重排分组并加中文说明。见 WSTG-LICENSE.txt。 来源与许可文件位于 `docs/third-party/assessment-review/`。
