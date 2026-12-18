# OWASP WSTG · WSTG-CONF-10 至 WSTG-INJT-10

仅用于核对报告引用的检查项与版本。出现编号不能证明此项已检查或通过。 按完整编号核对下列条目，未列出不等于编号无效。分类与说明取自同一快照；标有“……”的说明在上游快照中已截短。

## WSTG-CONF-10 · Content Security Policy

- 分组：Configuration and Deployment Management
- 说明：Review the Content-Security-Policy header or meta element to identify misconfigurations.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/10-Content_Security_Policy

## WSTG-CONF-11 · Path Confusion

- 分组：Configuration and Deployment Management
- 说明：Make sure application paths are configured and normalized consistently across all components (application, proxy, cache, CDN, WAF) that make decisions based on the path. Identify cases where trailing slashes, case sensitivity, or encoding differences cause a security control (auth/access rules, routing, cache keying) to be bypassed or behave inconsistently.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/11-Path_Confusion

## WSTG-CONF-12 · Additional Browser Security Controls

- 分组：Configuration and Deployment Management
- 说明：Identify improperly configured security headers. Assess the impact of misconfigured security headers. Validate the correct implementation of required security headers. Identify third-party scripts and style sheets and determine whether they are pinned with Subresource Integrity.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/12-Additional_Browser_Security_Controls

## WSTG-CONF-13 · Feature Flag Security Bypass

- 分组：Configuration and Deployment Management
- 说明：Identify feature flags and kill-switches that control security-relevant functionality. Determine whether feature flag states can be manipulated by an unauthorized client, and verify that backend security controls remain enforced independently of client-side flag state. Verify that security controls remain consistently enforced across flag transitions, rollbacks, staged deployments, and services o……
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/13-Feature_Flag_Security_Bypass

## WSTG-CONF-14 · Web Cache Poisoning

- 分组：Configuration and Deployment Management
- 说明：Identify which responses are cacheable and which request inputs form the cache key. Find unkeyed headers, cookies, query parameters, or method-override inputs that change the origin response. Confirm that a clean request without the unkeyed input receives the poisoned or incorrect cached response. Verify that authenticated or personalized responses are not stored under keys reachable by other use……
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/14-Web_Cache_Poisoning

## WSTG-CRYP-01 · Weak Transport Layer Security

- 分组：Weak Cryptography
- 说明：Validate the service configuration. Review the digital certificate's cryptographic strength and validity. Ensure that the TLS security is not bypassable and is properly implemented across the application.
- 原文：https://wstg.owasp.org/latest/13-Weak_Cryptography/01-Weak_Transport_Layer_Security

## WSTG-CRYP-02 · Padding Oracle

- 分组：Weak Cryptography
- 说明：Identify encrypted messages that rely on padding. Attempt to break the padding of the encrypted messages and analyze the returned error messages for further analysis.
- 原文：https://wstg.owasp.org/latest/13-Weak_Cryptography/02-Padding_Oracle

## WSTG-CRYP-03 · Sensitive Information Sent via Unencrypted Channels

- 分组：Weak Cryptography
- 说明：Identify sensitive information transmitted through the various channels. Assess the privacy and security of the channels used.
- 原文：https://wstg.owasp.org/latest/13-Weak_Cryptography/03-Sensitive_Information_Sent_via_Unencrypted_Channels

## WSTG-CRYP-04 · Weak Cryptographic Primitives

- 分组：Weak Cryptography
- 说明：Provide a guideline for the identification weak encryption or hashing uses and implementations. Identify weak digital signature algorithms and missing or incorrect signature verification.
- 原文：https://wstg.owasp.org/latest/13-Weak_Cryptography/04-Weak_Cryptographic_Primitives

## WSTG-ERRH-01 · Improper Error Handling

- 分组：Error Handling
- 说明：Identify existing error output. Analyze the different output returned. Determine whether errors expose sensitive information or cause the application to fail open.
- 原文：https://wstg.owasp.org/latest/12-Error_Handling/01-Improper_Error_Handling

## WSTG-IDNT-01 · Role Definitions

- 分组：Identity Management
- 说明：Identify and document roles used by the application. Attempt to switch, change, or access another role. Review the granularity of the roles and the needs behind the permissions given.
- 原文：https://wstg.owasp.org/latest/07-Identity_Management/01-Role_Definitions

## WSTG-IDNT-02 · User Registration Process

- 分组：Identity Management
- 说明：Verify that the identity requirements for user registration are aligned with business and security requirements. Validate the registration process.
- 原文：https://wstg.owasp.org/latest/07-Identity_Management/02-User_Registration_Process

## WSTG-IDNT-03 · Account Provisioning Process

- 分组：Identity Management
- 说明：Verify which accounts may provision other accounts and of what type.
- 原文：https://wstg.owasp.org/latest/07-Identity_Management/03-Account_Provisioning_Process

## WSTG-IDNT-04 · Account Enumeration and Guessable User Account

- 分组：Identity Management
- 说明：Review processes that pertain to user identification (*e.g.* registration, login, etc.). Enumerate users where possible through response analysis. Determine whether look-alike or differently normalized identifiers can impersonate, duplicate or take over an existing account.
- 原文：https://wstg.owasp.org/latest/07-Identity_Management/04-Account_Enumeration_and_Guessable_User_Account

## WSTG-IDNT-05 · Email Address Verification

- 分组：Identity Management
- 说明：Determine what an account can do before its email address is verified. Assess whether verification and email change flows bind the proof of ownership to the right address and account. Determine whether an attacker can pre-create or keep access to an account that will belong to the victim. Identify email address syntax that is read differently by the application and by the mail infrastructure, and……
- 原文：https://wstg.owasp.org/latest/07-Identity_Management/05-Email_Address_Verification

## WSTG-INFO-01 · Conduct Search Engine Reconnaissance for Information Leakage

- 分组：Information Gathering
- 说明：Identify what sensitive design and configuration information of the application, system, or organization is exposed directly (on the organization's site) or indirectly (via third-party services).
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/01-Conduct_Search_Engine_Reconnaissance_for_Information_Leakage

## WSTG-INFO-02 · Fingerprint Web Server

- 分组：Information Gathering
- 说明：Determine the version and type of a running web server to enable further discovery of any known vulnerabilities.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/02-Fingerprint_Web_Server

## WSTG-INFO-03 · Review Webserver Metafiles for Information Leakage

- 分组：Information Gathering
- 说明：Identify hidden or obfuscated paths and functionality through the analysis of metadata files. Extract and map other information that could lead to a better understanding of the systems at hand.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage

## WSTG-INFO-04 · Attack Surface Identification

- 分组：Information Gathering
- 说明：Enumerate all web applications within scope. Identify DNS names, domains, and virtual hosts associated with the target. Discover additional domains and subdomains using passive and active DNS techniques. Analyze digital certificates and Certificate Transparency logs for additional hostnames.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/04-Attack_Surface_Identification

## WSTG-INFO-05 · Review Web Page Content for Information Leakage

- 分组：Information Gathering
- 说明：Review web page comments, metadata, and redirect bodies to find any information leakage. Gather JavaScript files and review the JS code to better understand the application and to find any information leakage. Identify if source map files or other frontend debug files exist.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/05-Review_Web_Page_Content_for_Information_Leakage

## WSTG-INFO-06 · Identify Application Entry Points

- 分组：Information Gathering
- 说明：Identify possible entry and injection points through request and response analysis.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/06-Identify_Application_Entry_Points

## WSTG-INFO-07 · Map Execution Paths Through Application

- 分组：Information Gathering
- 说明：Map the target application and understand the principal workflows.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/07-Map_Execution_Paths_Through_Application

## WSTG-INFO-08 · Fingerprint Web Application Framework

- 分组：Information Gathering
- 说明：Fingerprint the components used by the web applications. Identify the versions of those components and determine whether any are outdated, unsupported, or affected by known vulnerabilities.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/08-Fingerprint_Web_Application_Framework

## WSTG-INFO-09 · Map Application Architecture

- 分组：Information Gathering
- 说明：Understand the architecture of the application and the technologies in use.
- 原文：https://wstg.owasp.org/latest/05-Information_Gathering/09-Map_Application_Architecture

## WSTG-INJT-01 · Reflected Cross Site Scripting

- 分组：Injection
- 说明：Identify variables that are reflected in responses. Assess the input they accept and the encoding that gets applied on return (if any).
- 原文：https://wstg.owasp.org/latest/11-Injection/01-Reflected_Cross_Site_Scripting

## WSTG-INJT-02 · Stored Cross Site Scripting

- 分组：Injection
- 说明：Identify stored input that is reflected on the client-side. Assess the input they accept and the encoding that gets applied on return (if any).
- 原文：https://wstg.owasp.org/latest/11-Injection/02-Stored_Cross_Site_Scripting

## WSTG-INJT-03 · HTTP Parameter Pollution

- 分组：Injection
- 说明：Identify the back end and the parsing method used. Assess injection points and try bypassing input filters using HPP.
- 原文：https://wstg.owasp.org/latest/11-Injection/03-HTTP_Parameter_Pollution

## WSTG-INJT-04 · SQL Injection

- 分组：Injection
- 说明：Identify SQL injection points. Assess the severity of the injection and the level of access that can be achieved through it.
- 原文：https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection

## WSTG-INJT-05 · LDAP Injection

- 分组：Injection
- 说明：Identify LDAP injection points. Assess the severity of the injection.
- 原文：https://wstg.owasp.org/latest/11-Injection/05-LDAP_Injection

## WSTG-INJT-06 · XML Injection

- 分组：Injection
- 说明：Identify XML injection points. Assess the types of exploits that can be attained and their severities.
- 原文：https://wstg.owasp.org/latest/11-Injection/06-XML_Injection

## WSTG-INJT-07 · SSI Injection

- 分组：Injection
- 说明：Identify SSI injection points. Assess the severity of the injection.
- 原文：https://wstg.owasp.org/latest/11-Injection/07-SSI_Injection

## WSTG-INJT-08 · XPath Injection

- 分组：Injection
- 说明：Identify XPATH injection points.
- 原文：https://wstg.owasp.org/latest/11-Injection/08-XPath_Injection

## WSTG-INJT-09 · IMAP SMTP Injection

- 分组：Injection
- 说明：Identify IMAP/SMTP injection points. Understand the data flow and deployment structure of the system. Assess the injection impacts.
- 原文：https://wstg.owasp.org/latest/11-Injection/09-IMAP_SMTP_Injection

## WSTG-INJT-10 · Code Injection

- 分组：Injection
- 说明：Identify injection points where you can inject code into the application. Assess the injection severity.
- 原文：https://wstg.owasp.org/latest/11-Injection/10-Code_Injection

取自 ARTEX 整理的 2026-11-24 数据快照。© OWASP Foundation. 本页按 CC BY-SA 4.0 共享。保留编号、原名、分类、截短说明与原文链接，重排分组并加中文说明。见 WSTG-LICENSE.txt。 来源与许可文件位于 `docs/third-party/assessment-review/`。
