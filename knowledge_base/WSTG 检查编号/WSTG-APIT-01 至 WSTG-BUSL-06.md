# OWASP WSTG · WSTG-APIT-01 至 WSTG-BUSL-06

仅用于核对报告引用的检查项与版本。出现编号不能证明此项已检查或通过。 按完整编号核对下列条目，未列出不等于编号无效。分类与说明取自同一快照；标有“……”的说明在上游快照中已截短。

## WSTG-APIT-01 · API Reconnaissance

- 分组：API Testing
- 说明：Find all API endpoints supported by the backend server code, documented or undocumented. Find all parameters for each endpoint supported by the backend server, documented or undocumented. Discover interesting data related to APIs in HTML and JavaScript sent to clients.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/01-API_Reconnaissance

## WSTG-APIT-02 · API Broken Object Level Authorization

- 分组：API Testing
- 说明：The objective of this test is to identify whether the API enforces proper **object-level authorization** checks, ensuring that users can only access and manipulate objects they are authorized to interact with.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/02-API_Broken_Object_Level_Authorization

## WSTG-APIT-03 · Excessive Data Exposure

- 分组：API Testing
- 说明：Identify API responses that contain more data than what the client application displays or requires. Detect sensitive fields returned in API responses such as password hashes, authentication tokens, internal object IDs, PII, or infrastructure details. Determine whether the API relies on client-side filtering rather than server-side field selection to control data exposure.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/03-Excessive_Data_Exposure

## WSTG-APIT-04 · API Broken Function Level Authorization

- 分组：API Testing
- 说明：The goal of this test is to determine if the API enforces **role or privilege-based access control** to restrict users from accessing or executing functions they are not authorized to use. This ensures that function-level security boundaries are properly enforced.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/04-API_Broken_Function_Level_Authorization

## WSTG-APIT-05 · Testing API Authentication Mechanisms

- 分组：API Testing
- 说明：Assess whether API keys are scoped, rotated, and transmitted securely. Determine whether bearer tokens are revocable after logout or credential change. Verify that OAuth 2.0 token scope is enforced at the authorization server and the resource server. Evaluate whether APIs that accept session cookies enforce CSRF defenses. Test whether authentication is enforced for every HTTP method on an endpoin……
- 原文：https://wstg.owasp.org/latest/16-API_Testing/05-Testing_API_Authentication_Mechanisms

## WSTG-APIT-06 · API Rate Limiting and Resource Consumption

- 分组：API Testing
- 说明：Verify that per-client and per-endpoint rate limits are enforced. Identify bypass techniques for existing rate limits. Confirm that pagination, batch operations, and query complexity are bounded. Verify that upload size, response size, and timeout controls exist.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/06-API_Rate_Limiting_and_Resource_Consumption

## WSTG-APIT-07 · API Mass Assignment

- 分组：API Testing
- 说明：Identify API endpoints that accept structured input (JSON, XML, form-encoded) for object creation or modification. Determine which object properties can be set through client-supplied data by comparing API responses across methods. Confirm whether privileged or internal-only properties are accepted through REST-specific vectors (PUT vs PATCH, nested JSON, content-type switching). Test GraphQL mut……
- 原文：https://wstg.owasp.org/latest/16-API_Testing/07-API_Mass_Assignment

## WSTG-APIT-09 · Inbound Webhooks

- 分组：API Testing
- 说明：Determine whether inbound webhook endpoints authenticate the sender. Verify tenant, project, and object binding so a valid event for one customer cannot affect another. Verify replay and duplicate-delivery handling. Verify that revoked integrations stop accepting events and remain manageable only by authorized principals.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/09-Inbound_Webhooks

## WSTG-APIT-10 · gRPC

- 分组：API Testing
- 说明：Identify gRPC and gRPC-Web endpoints and recover the service definitions. Determine whether reflection and built-in services expose information that should not be public. Assess whether authentication and authorization are enforced for every method, call type, and entry point. Assess how the service handles unexpected message content, sizes, and errors.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/10-gRPC

## WSTG-APIT-99 · GraphQL

- 分组：API Testing
- 说明：Assess that a secure and production-ready configuration is deployed. Validate all input fields against generic attacks. Ensure that proper access controls are applied.
- 原文：https://wstg.owasp.org/latest/16-API_Testing/99-GraphQL

## WSTG-ATHN-01 · Default Credentials

- 分组：Authentication
- 说明：Determine whether the application has any user accounts with default passwords. Review whether new user accounts are created with weak or predictable passwords.
- 原文：https://wstg.owasp.org/latest/08-Authentication/01-Default_Credentials

## WSTG-ATHN-02 · Weak Lock Out Mechanism

- 分组：Authentication
- 说明：Evaluate the account lockout mechanism's ability to mitigate brute force password guessing. Evaluate the unlock mechanism's resistance to unauthorized account unlocking.
- 原文：https://wstg.owasp.org/latest/08-Authentication/02-Weak_Lock_Out_Mechanism

## WSTG-ATHN-03 · Bypassing Authentication Schema

- 分组：Authentication
- 说明：Ensure that authentication is applied across all services that require it.
- 原文：https://wstg.owasp.org/latest/08-Authentication/03-Bypassing_Authentication_Schema

## WSTG-ATHN-04 · Vulnerable Remember Password

- 分组：Authentication
- 说明：Validate that the generated session is managed securely and do not put the user's credentials in danger.
- 原文：https://wstg.owasp.org/latest/08-Authentication/04-Vulnerable_Remember_Password

## WSTG-ATHN-05 · Browser Cache Weaknesses

- 分组：Authentication
- 说明：Review if the application stores sensitive information on the client-side. Review if access can occur without authorization.
- 原文：https://wstg.owasp.org/latest/08-Authentication/05-Browser_Cache_Weaknesses

## WSTG-ATHN-06 · Weak Authentication Methods

- 分组：Authentication
- 说明：Determine the resistance of the application against brute force password guessing using available password dictionaries by evaluating the length, complexity, reuse, and aging requirements of passwords.
- 原文：https://wstg.owasp.org/latest/08-Authentication/06-Weak_Authentication_Methods

## WSTG-ATHN-07 · Weak Security Question Answer

- 分组：Authentication
- 说明：Determine the complexity and how straight-forward the questions are. Assess possible user answers and brute force capabilities.
- 原文：https://wstg.owasp.org/latest/08-Authentication/07-Weak_Security_Question_Answer

## WSTG-ATHN-08 · Weak Password Change or Reset Functionalities

- 分组：Authentication
- 说明：Determine whether the password change and reset functionality allows accounts to be compromised.
- 原文：https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities

## WSTG-ATHN-09 · Weaker Authentication in Alternative Channel

- 分组：Authentication
- 说明：Identify alternative authentication channels. Assess the security measures used and if any bypasses exists on the alternative channels.
- 原文：https://wstg.owasp.org/latest/08-Authentication/09-Weaker_Authentication_in_Alternative_Channel

## WSTG-ATHN-10 · Multi-Factor Authentication (MFA)

- 分组：Authentication
- 说明：Identify the type of MFA used by the application. Determine whether the MFA implementation is robust and secure. Attempt to bypass the MFA.
- 原文：https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication

## WSTG-ATHN-11 · SAML Authentication

- 分组：Authentication
- 说明：Identify the SAML flow in use and the endpoints involved. Determine whether the SP validates the signature, and that the signature covers the data the SP uses. Determine whether the SP enforces the conditions in the assertion (audience, validity period, recipient, and request binding). Assess whether assertions can be replayed or accepted from an untrusted source.
- 原文：https://wstg.owasp.org/latest/08-Authentication/11-SAML_Authentication

## WSTG-ATHN-12 · Passkeys and WebAuthn

- 分组：Authentication
- 说明：Determine whether the RP verifies the challenge, origin and RP ID on registration and authentication. Assess whether recovery and fallback paths weaken the protection that passkeys provide. Determine whether adding, listing and removing credentials is protected. Assess how the RP handles user identification and the data it stores for credentials.
- 原文：https://wstg.owasp.org/latest/08-Authentication/12-Passkeys_and_WebAuthn

## WSTG-ATHN-13 · OpenID Connect Relying Party

- 分组：Authentication
- 说明：Confirm the RP validates issuer discovery and authentication claims before creating a session. Confirm account identity is bound to '(iss, sub)', not to email alone. Confirm account-linking and recovery flows cannot attach an attacker-controlled identity to another user's account. Confirm mix-up defenses when the RP can use more than one OP. Confirm the RP enforces requested authentication streng……
- 原文：https://wstg.owasp.org/latest/08-Authentication/13-OpenID_Connect_Relying_Party

## WSTG-ATHZ-01 · Directory Traversal and File Include

- 分组：Authorization
- 说明：Identify injection points that pertain to path traversal. Assess bypassing techniques and identify the extent of path traversal.
- 原文：https://wstg.owasp.org/latest/09-Authorization/01-Directory_Traversal_File_Include

## WSTG-ATHZ-02 · Bypassing Authorization Schema

- 分组：Authorization
- 说明：Assess if unauthenticated, horizontal, or vertical access is possible.
- 原文：https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema

## WSTG-ATHZ-03 · Privilege Escalation

- 分组：Authorization
- 说明：Identify injection points related to privilege manipulation. Fuzz or otherwise attempt to bypass security measures.
- 原文：https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation

## WSTG-ATHZ-04 · Insecure Direct Object References

- 分组：Authorization
- 说明：Identify points where object references may occur. Assess the access control measures and if they're vulnerable to IDOR.
- 原文：https://wstg.owasp.org/latest/09-Authorization/04-Insecure_Direct_Object_References

## WSTG-ATHZ-05 · OAuth Weaknesses

- 分组：Authorization
- 说明：Determine if OAuth2 implementation is vulnerable or using a deprecated or custom implementation.
- 原文：https://wstg.owasp.org/latest/09-Authorization/05-OAuth_Weaknesses

## WSTG-BUSL-01 · Business Logic Data Validation

- 分组：Business Logic
- 说明：Identify data injection points. Validate that all checks are occurring on the backend and can't be bypassed. Attempt to break the format of the expected data and analyze how the application is handling it. Determine whether parameters that the frontend restricts (type, range, set of allowed values, or relationship to other fields) are restricted again on the server.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/01-Business_Logic_Data_Validation

## WSTG-BUSL-02 · Ability to Forge Requests

- 分组：Business Logic
- 说明：Review the project documentation looking for guessable, predictable, or hidden functionality of fields. Insert logically valid data in order to bypass normal business logic workflow.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/02-Ability_to_Forge_Requests

## WSTG-BUSL-03 · Integrity Checks

- 分组：Business Logic
- 说明：Review the project documentation for components of the system that move, store, or handle data. Determine what type of data is logically acceptable by the component and what types the system should guard against. Determine who should be allowed to modify or read that data in each component. Attempt to insert, update, or delete data values used by each component that should not be allowed per the……
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/03-Integrity_Checks

## WSTG-BUSL-04 · Process Timing

- 分组：Business Logic
- 说明：Review the project documentation for system functionality that may be impacted by time. Develop and execute misuse cases.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/04-Process_Timing

## WSTG-BUSL-05 · Number of Times a Function Can Be Used Limits

- 分组：Business Logic
- 说明：Identify functions that must set limits to the times they can be called. Assess if there is a logical limit set on the functions and if it is properly validated.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/05-Number_of_Times_a_Function_Can_Be_Used_Limits

## WSTG-BUSL-06 · Circumvention of Work Flows

- 分组：Business Logic
- 说明：Review the project documentation for methods to skip or go through steps in the application process in a different order from the intended business logic flow. Develop a misuse case and try to circumvent every logic flow identified.
- 原文：https://wstg.owasp.org/latest/14-Business_Logic/06-Circumvention_of_Work_Flows

取自 ARTEX 整理的 2026-11-24 数据快照。© OWASP Foundation. 本页按 CC BY-SA 4.0 共享。保留编号、原名、分类、截短说明与原文链接，重排分组并加中文说明。见 WSTG-LICENSE.txt。 来源与许可文件位于 `docs/third-party/assessment-review/`。
