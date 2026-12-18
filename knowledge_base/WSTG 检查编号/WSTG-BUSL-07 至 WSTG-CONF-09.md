# OWASP WSTG · WSTG-BUSL-07 至 WSTG-CONF-09

仅用于核对报告引用的检查项与版本。出现编号不能证明此项已检查或通过。 按完整编号核对下列条目，未列出不等于编号无效。分类与说明取自同一快照；标有“……”的说明在上游快照中已截短。

## WSTG-BUSL-07 · Defenses Against Application Misuse

- 分组：Business Logic
- 说明：Generate notes from all tests conducted against the system. Review which tests had a different functionality based on aggressive input. Understand the defenses in place and verify if they are enough to protect the system against bypassing techniques.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/07-Defenses_Against_Application_Misuse

## WSTG-BUSL-08 · Upload of Unexpected File Types

- 分组：Business Logic
- 说明：Verify that temporary file references remain bound to the uploading user, original field, and validated file type. Determine whether expired or missing upload metadata causes the application to reject the reference or safely revalidate the underlying file. Check whether references can be reused in fields with different validation requirements or by users who do not own the files. Verify that file……
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/08-Upload_of_Unexpected_File_Types

## WSTG-BUSL-09 · Upload of Malicious Files

- 分组：Business Logic
- 说明：Identify the file upload functionality. Review the project documentation to identify what file types are considered acceptable, and what types would be considered dangerous or malicious. If documentation is not available then consider what would be appropriate based on the purpose of the application. Determine how the uploaded files are processed. Obtain or create a set of malicious files for tes……
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/09-Upload_of_Malicious_Files

## WSTG-BUSL-10 · Payment Functionality

- 分组：Business Logic
- 说明：Determine whether the business logic for the e-commerce functionality is robust. Understand how the payment functionality works. Determine whether the payment functionality is secure. Determine whether concurrent requests can bypass limits, reuse single-use values or reach states the workflow should not allow.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/10-Payment_Functionality

## WSTG-BUSL-11 · Denial of Inventory

- 分组：Business Logic
- 说明：Identify which actions remove business resources from availability. Verify eligibility and aggregate allocation limits across reservation states and booking paths. Demonstrate the effect on another eligible customer and verify recovery.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/11-Denial_of_Inventory

## WSTG-CLNT-01 · DOM-Based Cross Site Scripting

- 分组：Client-side
- 说明：Identify DOM sinks. Build payloads that pertain to every sink type.
- 原文：https://wstg.owasp.org/latest/15-Client-side/01-DOM-based_Cross_Site_Scripting

## WSTG-CLNT-02 · JavaScript Execution

- 分组：Client-side
- 说明：Identify sinks and possible JavaScript injection points.
- 原文：https://wstg.owasp.org/latest/15-Client-side/02-JavaScript_Execution

## WSTG-CLNT-03 · HTML Injection

- 分组：Client-side
- 说明：Identify HTML injection points and assess the severity of the injected content. Assess what injected markup can do when script execution is blocked, for example by a Content Security Policy. Determine whether same-origin HTML Injection can undermine CSRF defenses that rely exclusively on HTTP Origin validation. Assess whether XSS can initiate authenticated state-changing requests without addition……
- 原文：https://wstg.owasp.org/latest/15-Client-side/03-HTML_Injection

## WSTG-CLNT-04 · Client-side URL Redirect

- 分组：Client-side
- 说明：Identify injection points that handle URLs or paths. Assess the locations that the system could redirect to.
- 原文：https://wstg.owasp.org/latest/15-Client-side/04-Client-side_URL_Redirect

## WSTG-CLNT-05 · CSS Injection

- 分组：Client-side
- 说明：Identify CSS injection points. Assess the impact of the injection.
- 原文：https://wstg.owasp.org/latest/15-Client-side/05-CSS_Injection

## WSTG-CLNT-06 · Client-side Resource Manipulation

- 分组：Client-side
- 说明：Identify sinks with weak input validation. Assess the impact of the resource manipulation.
- 原文：https://wstg.owasp.org/latest/15-Client-side/06-Client-side_Resource_Manipulation

## WSTG-CLNT-07 · Cross Origin Resource Sharing

- 分组：Client-side
- 说明：Identify endpoints that implement CORS. Ensure that the CORS configuration is secure or harmless.
- 原文：https://wstg.owasp.org/latest/15-Client-side/07-Cross_Origin_Resource_Sharing

## WSTG-CLNT-08 · Clickjacking

- 分组：Client-side
- 说明：Assess application vulnerability to clickjacking attacks.
- 原文：https://wstg.owasp.org/latest/15-Client-side/08-Clickjacking

## WSTG-CLNT-09 · WebSockets

- 分组：Client-side
- 说明：Identify the usage of WebSockets. Assess its implementation by using the same tests on normal HTTP channels. Verify that authentication and authorization are enforced for the handshake and for every subsequent frame, subscription, and pushed event. Verify that Origin allowlisting uses exact scheme, host, and port comparison.
- 原文：https://wstg.owasp.org/latest/15-Client-side/09-WebSockets

## WSTG-CLNT-10 · Web Messaging

- 分组：Client-side
- 说明：Assess the security of the message's origin. Validate that it's using safe methods and validating its input.
- 原文：https://wstg.owasp.org/latest/15-Client-side/10-Web_Messaging

## WSTG-CLNT-11 · Browser Storage

- 分组：Client-side
- 说明：Determine whether the site is storing sensitive data in client-side storage. The code handling of the storage objects should be examined for possibilities of injection attacks, such as utilizing unvalidated input or vulnerable libraries.
- 原文：https://wstg.owasp.org/latest/15-Client-side/11-Browser_Storage

## WSTG-CLNT-12 · Cross Site Script Inclusion

- 分组：Client-side
- 说明：Locate sensitive data across the system. Assess the leakage of sensitive data through various techniques.
- 原文：https://wstg.owasp.org/latest/15-Client-side/12-Cross_Site_Script_Inclusion

## WSTG-CLNT-13 · Reverse Tabnabbing

- 分组：Client-side
- 说明：Identify links and 'window.open()' calls that open a new tab or window without 'noopener'. Assess whether a page opened from the application can change the location of the original page through 'window.opener'.
- 原文：https://wstg.owasp.org/latest/15-Client-side/13-Reverse_Tabnabbing

## WSTG-CLNT-14 · Client-side Template Injection

- 分组：Client-side
- 说明：Identify the client-side framework and its version used by the application. Detect injection points where user input is reflected into the DOM and processed by the template engine. Assess if the injection allows for arbitrary JavaScript execution (XSS) via the template syntax.
- 原文：https://wstg.owasp.org/latest/15-Client-side/14-Client-Side_Template_Injection

## WSTG-CLNT-15 · DOM Clobbering

- 分组：Client-side
- 说明：Identify injection points where user-supplied HTML keeps its 'id' or 'name' attributes. Identify scripts that read global variables, 'document' properties, or form properties that may be undefined, and pass them to sensitive operations. Assess whether clobbering those references changes the behavior of the application.
- 原文：https://wstg.owasp.org/latest/15-Client-side/15-DOM_Clobbering

## WSTG-CLNT-16 · Cross-Site Leaks

- 分组：Client-side
- 说明：Identify responses that change with the authenticated user's state or data. Determine whether a cross-site page can observe those differences through browser side channels. Assess whether the application uses the browser defenses that stop cross-site requests or remove the side channels.
- 原文：https://wstg.owasp.org/latest/15-Client-side/16-Cross_Site_Leaks

## WSTG-CLNT-17 · Client-side Path Traversal

- 分组：Client-side
- 说明：Identify inputs that reach the path of a client-side request. Determine which unintended endpoints, methods, and actions those inputs can reach. Assess the impact, including bypass of anti-CSRF defenses and escalation to Cross Site Scripting.
- 原文：https://wstg.owasp.org/latest/15-Client-side/17-Client-side_Path_Traversal

## WSTG-CLNT-18 · Service Workers

- 分组：Client-side
- 说明：Identify the service workers an application registers and the scope each one controls. Determine whether an attacker can influence which script is registered, its scope, or the scripts it loads. Assess whether the worker's cache and fetch handling can expose or substitute sensitive responses. Determine whether a worker keeps running after logout or after a vulnerability is fixed.
- 原文：https://wstg.owasp.org/latest/15-Client-side/18-Service_Workers

## WSTG-CLNT-19 · DNS Rebinding

- 分组：Client-side
- 说明：Identify services in scope that are reachable only from the local machine or an internal network and are used from a browser. Determine whether those services accept requests with an unexpected 'Host' header and without authentication. Determine whether server-side URL fetching can be redirected to internal addresses by changing DNS answers between validation and use.
- 原文：https://wstg.owasp.org/latest/15-Client-side/19-DNS_Rebinding

## WSTG-CLNT-20 · Server-Sent Events

- 分组：Client-side
- 说明：Identify the use of Server-Sent Events and how each stream is authenticated. Determine whether a stream can be read from another origin or by another user. Verify that authorization is enforced when the stream is opened, for every event it sends, and after the user's access changes. Assess whether user-controlled data can inject fields or events into the stream, or script into the page that consu……
- 原文：https://wstg.owasp.org/latest/15-Client-side/20-Server-Sent_Events

## WSTG-CONF-01 · Network Infrastructure Configuration

- 分组：Configuration and Deployment Management
- 说明：Review the applications' configurations set across the network and validate that they are not vulnerable. Validate that used frameworks and systems are secure and not susceptible to known vulnerabilities due to unmaintained software or default settings and credentials. Where the infrastructure is cloud-hosted or containerized, review network isolation controls (security groups/NSGs, VPC/subnet la……
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/01-Network_Infrastructure_Configuration

## WSTG-CONF-02 · Application Platform Configuration

- 分组：Configuration and Deployment Management
- 说明：Ensure that default, sample, and known files have been removed from the deployed platform, container image, or serverless package. Validate that no debugging code, debug endpoints, debug modes, or unused modules/dependencies are left enabled in production environments. Review the logging mechanisms set in place for the application, including what sensitive data may be captured and who/what can ac……
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/02-Application_Platform_Configuration

## WSTG-CONF-03 · Review Old Backup and Unreferenced Files for Sensitive Information

- 分组：Configuration and Deployment Management
- 说明：Find and analyze old, backup, and unreferenced files - including files exposed only through their extension, and objects left in cloud storage - that might contain sensitive information. Validate that no system or framework bypasses exist for any rules put in place to prevent these files from being served.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information

## WSTG-CONF-04 · Enumerate Infrastructure and Application Admin Interfaces

- 分组：Configuration and Deployment Management
- 说明：Identify hidden administrator interfaces and functionality, including cloud, container-orchestration, API-management, and CI/CD management consoles. Check any discovered interface for default, weak, or reused credentials, and for exposure to networks/users beyond those intended.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/04-Enumerate_Infrastructure_and_Application_Admin_Interfaces

## WSTG-CONF-05 · HTTP Methods

- 分组：Configuration and Deployment Management
- 说明：Enumerate supported HTTP methods. Test for access control bypass. Test HTTP method overriding techniques.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/05-HTTP_Methods

## WSTG-CONF-06 · HTTP Strict Transport Security

- 分组：Configuration and Deployment Management
- 说明：Review the HSTS header, its directives, and their values for consistency with current best practice. Confirm the site is protected against the first-request trust gap, either via preload or an otherwise hardened HTTP-to-HTTPS path. Confirm HSTS is applied consistently across the domain and relevant subdomains, and does not mask mixed-content issues.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security

## WSTG-CONF-07 · File Permissions

- 分组：Configuration and Deployment Management
- 说明：Review and identify any rogue file permissions on the host filesystem, in container images/filesystems, and on cloud storage objects. Assess whether Kubernetes volume mounts and 'securityContext' settings enforce least-privilege access to files and secrets. Identify secrets stored with overly broad permissions, wherever they are held (filesystem, container image, orchestration secret store, cloud……
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/07-File_Permissions

## WSTG-CONF-08 · Subdomain Takeover

- 分组：Configuration and Deployment Management
- 说明：Enumerate all possible domains (previous and current), including wildcard-covered names. Identify any forgotten or misconfigured domains, and any dangling-service signature not covered by a known response fingerprint. Identify links and resources that point to external domains, buckets, or accounts that no longer exist and could be claimed. Where a takeover is confirmed feasible, assess whether t……
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/08-Subdomain_Takeover

## WSTG-CONF-09 · Cloud Storage

- 分组：Configuration and Deployment Management
- 说明：Assess that the access control configuration for the storage services (bucket/container-level public access, and object/principal-level ACLs or IAM policies) is properly in place. Assess whether signed/presigned URLs are scoped, time-limited, and handled appropriately. Assess whether object versioning and lifecycle configuration could expose old or supposedly-removed sensitive data.
- 原文：https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/09-Cloud_Storage

取自 ARTEX 整理的 2026-11-24 数据快照。© OWASP Foundation. 本页按 CC BY-SA 4.0 共享。保留编号、原名、分类、截短说明与原文链接，重排分组并加中文说明。见 WSTG-LICENSE.txt。 来源与许可文件位于 `docs/third-party/assessment-review/`。
