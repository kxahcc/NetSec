> **Draft · revision 1** — This document has not completed review and is not a final conclusion.

# Host · http://127.0.0.1:9100/login.php Test Report

Report ID: `rpt_50246ac10a86e226`

Generated at: `2026-11-21T01:56:05.026220+00:00`

Source SHA-256: `50246ac10a86e2261cc327a486620354489d6877d22ee2b16fb0ebe2ed3ed506`

Model: `deepseek-flash`

> **Partial report (not final)** — this snapshot covers 695 event(s); reason: Host settlement remains incomplete. Raising the budget and resuming continues from the breakpoint; supersede this version when it does.

Distinct categories after dedup: `14`

Findings downgraded for insufficient evidence: `4`

## Executive summary

Current phase is Host run review. Confirmed findings: 15; Host terminal states: succeeded=1. The engagement contains 1 asset(s), 1 approved asset(s), 5 observed Web URL(s), 7 non-destructive Web candidate finding(s), 1 Host Agent run record(s), 1 synced host evidence package(s), and 0 open agent action(s) for repair, retry, approval or recovery. Coverage: 10 discovered endpoint(s) remain unvisited; 7 endpoint(s) still lack an evidence-backed surface review; 0 of 10 structural class suggestion(s) carry no claim (advisory exploration, not a mandatory class matrix).

**Scope note**: this report covers only this mission's own evidence and conclusions. An empty confirmed-findings list means nothing was confirmed *within this mission*; the aggregated confirmed result is in the project-scope report, and the attack-surface observations in this report are not findings.

## Vulnerability overview

The assessment recorded 15 confirmed findings and 3 candidate findings. It was based on one completed host run, with one host run in total, and 188 target-bound evidence records. The report/ledger agreement is consistent, with no unmatched rows or ledger-only claims, so the confirmed count can be cited directly.

The highest risk level is high. The confirmed high-risk set includes absolute-path local file inclusion via the 'page' parameter in the DVWA File Inclusion endpoint, a tokenless GET-based password-change CSRF in the DVWA CSRF endpoint, reflected XSS in the 'name' parameter of the DVWA Reflected XSS endpoint, DOM-based XSS in the 'default' parameter of the DVWA XSS (DOM) endpoint, and OS command injection in the 'ip' parameter of the DVWA Command Injection endpoint.

Confirmed medium-severity findings include a weak session cookie issue at the site root, SQL injection at the SQL injection endpoint and the blind SQL injection endpoint, a session-cookie issue at the brute-force endpoint, information disclosure at setup.php, and a file-upload finding at the upload endpoint. The supplied top-finding title for the root session issue states that PHPSESSID is issued without HttpOnly/Secure and is readable from the client.

Confirmed low-severity findings are information-disclosure issues at the hackable flags, hackable uploads, phpinfo.php, and hackable users paths. The candidate set contains two medium items: unauthenticated information exposure at setup.php and a file-upload surface at the writable uploads path; it also contains one informational login-interface finding at login.php.

## Safety boundary

- Stage 1 Web Asset Intelligence remains non-destructive and records candidate findings only.
- Stage 2 handoff requires approved Stage2-ready assets: Web/domain assets need Web surface coverage, while explicit IP/service targets may enter direct Host review.
- Open mode auto-approves authorized actions; Scope, RoE, tool policy and evidence gates remain enforced, and out-of-scope actions stay blocked.
- Synced Host evidence stays target-bound and references run artifacts rather than embedding raw content.
- The report references target-bound evidence artifacts and does not embed raw tool output or secrets.

## Test conclusion

Confirmed findings, candidate findings, highest risk level and stage progress.

| Confirmed findings | Candidate findings | Observation rows | Unrated rows | Highest risk | Highest candidate risk | Stage 1 mapping complete | Stage 2 host started |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 15 | 3 | 4 | 3 | high | medium | True | True |

## Scope and authorization

Immutable authorization snapshot used by Stage 1 and Stage 2.

| Authorization snapshot | Authorized targets | Risk mode | Denied patterns | Quotas | Credential references | Created | Scope note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| scope_c9715b80176a4f378a5ee8d1b0710ae4 | http://127.0.0.1:9100/login.php | Open mode | - | Auto-approve candidates: True, Deep-test targets: 5, DNS verifications: 5000, HTTP probes: 2000, Passive candidate assets: 10000, Port scans: 100 | 0 | 2026-11-21T00:49:47.835505+00:00 | **Scope note**: this report covers only this mission's own evidence and conclusions. An empty confirmed-findings list means nothing was confirmed *within this mission*; the aggregated confirmed result is in the project-scope report, and the |

## Assets and operator decisions

Normalized assets with approval state and boundary hints.

| Type | Target | Status | Ownership confidence | Risk flags | Source count |
| --- | --- | --- | --- | --- | --- |
| url | http://127.0.0.1:9100/login.php | approved | unknown | - | 1 |

## Web attack surface

Approved Stage 1 Web surface observations and asset-service relations.

| Assessed assets | URLs | Observed paths | API endpoints | Admin interfaces | Login interfaces | Exposure signals | Technologies |
| --- | --- | --- | --- | --- | --- | --- | --- |
| asset_url_798054e338c75cb22395 | http://127.0.0.1:9100/login.php, http://127.0.0.1:9100/, http://127.0.0.1:9100/setup.php, http://127.0.0.1:9100/robots.txt, http://127.0.0.1:9100/hackable/uploads/ | /login.php, /, /setup.php, /robots.txt, /dvwa/css/login.css, /hackable/uploads/ | - | - | http://127.0.0.1:9100/login.php, /login.php, /setup.php | Unauthenticated /setup.php returns HTTP 200 and rendered install state, Setup page discloses web user 'www-data' and absolute path /var/www/html/hackable/uploads/, Setup page reports the uploads folder as writable, robots.txt present but hi | Apache HTTP Server 2.4.25, Debian, PHP, DVWA v1.10 *Development* |
| - | - | - | - | - | - | - | Apache HTTP Server 2.4.25, Debian, PHP |
| - | - | - | - | - | - | - | Apache/2.4.25 (Debian), PHP, DVWA v1.10 |
| - | - | - | - | - | - | - | Apache/2.4.25 (Debian), PHP, DVWA v1.10 |

## Endpoint coverage

Discovered 41 endpoint(s): 31 requested by a tool, 10 discovered but never requested.

No items recorded.

## Coverage gaps

Canonical coverage debt: 23 item(s); input points 44, endpoints visited 31/41.

| Class | class_code | Status | Units | Claims | Accepted claims | Detail |
| --- | --- | --- | --- | --- | --- | --- |
| auth | auth | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/brute: surface_semantics_requires_review_or_justified_narrowing |
| brute force | brute_force | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/brute: surface_semantics_requires_review_or_justified_narrowing |
| brute force | brute_force | untried | 1 | 0 | 0 | http://127.0.0.1:9100/login.php: model_applicability_requires_verdict_or_narrowing |
| brute force | brute_force | untried | 1 | 0 | 0 | http://127.0.0.1:9100/login.php: model_applicability_requires_verdict_or_narrowing |
| csrf | csrf | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/captcha: model_applicability_requires_verdict_or_narrowing |
| Unclassified | evidence_triage | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/brute: strong target evidence has not been attributed to a model-owned hypothesis or explicitly disposed of |
| Unclassified | evidence_triage | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/brute: strong target evidence has not been attributed to a model-owned hypothesis or explicitly disposed of |
| file upload | file_upload | untried | 1 | 0 | 0 | http://127.0.0.1:9100/hackable/uploads: surface_semantics_requires_review_or_justified_narrowing |
| info disclosure | info_disclosure | untried | 1 | 0 | 0 | http://127.0.0.1:9100/hackable: Original and narrower revision both failed Judge verification. |
| Unclassified | mutation | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/exec: durable mutation has not been verified as restored |
| Unclassified | mutation | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/xss_s: durable mutation has not been verified as restored |
| Unclassified | mutation | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/exec: durable mutation has not been verified as restored |
| path traversal | path_traversal | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/view_source.php: surface_semantics_requires_review_or_justified_narrowing |
| path traversal | path_traversal | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/view_help.php: surface_semantics_requires_review_or_justified_narrowing |
| Unclassified | state_change | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/captcha: model_applicability_requires_verdict_or_narrowing |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/csp: The include parameter was never driven to target-triggered execution and no browser execution is available in settlement; xss at the CSP module is blocked, not refuted. |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/brute: Second transport triage debt at the same endpoint: no POST body submission was ever observed, so the mechanism is preserved as unproven rather than refuted. |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/csp: No target-triggered client execution evidence existed for the CSP module on the GET transport either; mechanism preserved as unproven debt. |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/upload: The upload state change was verified with a readback but never restored to a verified baseline; recorded as blocked so the unresolved mutation is preserved as operational debt. |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/javascript: The phrase input produced no execution receipt or verifying readback; mechanism preserved as blocked partial debt for later validation. |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/xss_s: Stored-XSS effect could not be bound to an execution or independent readback, so the module stays blocked rather than claimed. |
| Unclassified | surface_review | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/captcha: password_conf was discovered but never driven to a control/effect pair, so no captcha state-change or CSRF effect exists; mechanism remains unproven debt. |
| xss | xss | untried | 1 | 0 | 0 | http://127.0.0.1:9100/vulnerabilities/csp: surface_semantics_requires_review_or_justified_narrowing |

## Verification consistency

Canonical ledger and report both contain 15 confirmed row(s) -- they agree. Observations (surface facts) never count as findings; only ledger-accepted findings do.

| Metric | Target | Detail |
| --- | --- | --- |
| report_ledger_consistent | True |  |

## Attack-surface observations

4 mapping observation(s): facts the crawl/probe saw. They are not findings; any bound evidence is retained on the row.

| Observation | Category | Target | Parameter | evidence_count | evidence_refs | Verdict | Next step |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Apache Detection | 未分类 | http://127.0.0.1:9100/login.php |  | 1 | Evidence 177 | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Cookies without HttpOnly attribute - Detect | 敏感信息泄露 | 127.0.0.1:9100 |  | 1 | Evidence 177 | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Missing Cookie SameSite Strict | 敏感信息泄露 | http://127.0.0.1:9100/login.php |  | 1 | Evidence 177 | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Login credential POST surface guarded by client-side security cookie; CSRF token handling unconfirmed | 未分类 | http://127.0.0.1:9100/login.php | username,password | 2 | Evidence 184, Evidence 182 | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |

### Absolute-path local file inclusion via the 'page' parameter in DVWA File Inclusi

- Risk: 高 | Status: verified
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: path_traversal / CWE-98
- Target: http://127.0.0.1:9100/vulnerabilities/fi (GET)
- Parameter: page
- Impact: An authenticated user can read any file that the web-server process can read, including application source and configuration material such as database connection settings. Only /etc/passwd disclosure was demonstrated; disclosure of configuration credentials and any chain to code execution were not established and are not claimed.
- Details: A confirmed path-traversal/file-inclusion finding at the DVWA File Inclusion endpoint. The supplied title identifies absolute-path local file inclusion via the 'page' parameter; the status is confirmed and two evidence records are attached.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/fi (method and target as recorded; payload not supplied in the facts)`
- PoC: `1. Authenticate to /login.php. 2. GET http://127.0.0.1:9100/vulnerabilities/fi/?page=%2Fetc%2Fpasswd -> HTTP 200 body contains /etc/passwd account lines. 3. Control: GET http://127.0.0.1:9100/vulnerabilities/fi/?page=file1.php -> HTTP 200 normal module page (no account lines).`
- Test method: L5 影响验证
- Evidence: Evidence 147, Evidence 145
- Remediation: Never pass user input to include/require. Map a fixed allowlist of page identifiers to known file paths (or use a template resolver) and reject anything that is not an exact allowlisted key. Disable allow_url_include, set open_basedir to the application tree, and run the application with least filesystem privilege.

### Cross-Site Request Forgery: tokenless GET-based password change in DVWA CSRF mod

- Risk: 高 | Status: verified
- CVSS 3.1: 8.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H)
- Category/CWE: csrf / CWE-352
- Target: http://127.0.0.1:9100/vulnerabilities/csrf (GET)
- Parameter: password_new
- Impact: An unauthenticated attacker who can induce a logged-in DVWA user to load a crafted URL or image can silently take over that account: the victim's password becomes attacker-chosen, granting the attacker the victim's authorization level (including administrative capability on this deployment) and locking the legitimate user out until the password is reset. No pre-existing credential and no victim interaction beyond loading a page is required.
- Details: A confirmed CSRF finding at the DVWA CSRF endpoint. The supplied title identifies a tokenless GET-based password change; the status is confirmed and one evidence record is attached.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/csrf (method and target as recorded; payload not supplied in the facts)`
- PoC: `1) Precondition/oracle: authenticated GET http://127.0.0.1:9100/vulnerabilities/brute/?username=admin&password=password&Login=Login returns 'Welcome to the password protected area admin', proving the original credential authenticates. 2) Tokenless change: authenticated GET http://127.0.0.1:9100/vulnerabilities/csrf/?password_new=TmpPw7741&password_conf=TmpPw7741&Change=Change — no user_token field, no POST body, no CSRF header; the response reports the password change succeeded. 3) Independent readback: the same authentication oracle now accepts TmpPw7741, proving the state change took effect.`
- Test method: L5 影响验证
- Evidence: Evidence 41
- Remediation: Require a per-session, unpredictable anti-CSRF token validated server-side on the password-change form; accept the change only via POST with that token; require the current password (re-authentication) before setting a new one; set the session cookie SameSite=Strict/Lax with Secure and HttpOnly; and invalidate/rotate the session identifier after a credential change so a forged or replayed request cannot ride an existing session.

### Reflected Cross-Site Scripting in the 'name' parameter of the DVWA Reflected XSS

- Risk: 高 | Status: verified
- CVSS 3.1: 6.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N)
- Category/CWE: xss / CWE-79
- Target: http://127.0.0.1:9100/vulnerabilities/xss_r (GET)
- Parameter: name
- Impact: An attacker who can induce a victim (any authenticated DVWA user, or an unauthenticated visitor if the module is reachable in their session context) to follow a crafted link executes arbitrary JavaScript in the application's origin. That allows theft of the session identifier PHPSESSID, which is issued without HttpOnly or Secure and is readable from client-side script, and enables actions on behalf of the victim within DVWA. Scope is limited to the DVWA application and the browser session of the user who follows the crafted URL; no server-side code execution was demonstrated for this finding.
- Details: A confirmed reflected XSS finding at the DVWA Reflected XSS endpoint. The supplied title identifies the 'name' parameter; the status is confirmed and two evidence records are attached.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/xss_r (method and target as recorded; payload not supplied in the facts)`
- PoC: `1. Authenticate to http://127.0.0.1:9100/login.php (default admin credential) so a session cookie is established. 2. Request http://127.0.0.1:9100/vulnerabilities/xss_r/?name=<script>document.title='XSSMK7731'</script> 3. Observe that the response embeds the script unencoded in the 'Hello ...' output region and that the browser executes it: the observed document title is exactly XSSMK7731 (browser_verify evidence 6f2c5fc1). 4. A control request with a non-script marker (zx9q<b>mk7731</b>) returned the markup unencoded in the same region, distinguishing a real HTML sink from a text-only reflect`
- Test method: L5 影响验证
- Evidence: Evidence 91, Evidence 96
- Remediation: Encode all reflected output contextually (e.g. htmlspecialchars with ENT_QUOTES) before writing user input into HTML, validate the 'name' parameter against an allowlist where feasible, and add a restrictive Content-Security-Policy. Also set HttpOnly and Secure on the PHPSESSID cookie so that any residual script execution cannot read the session identifier.

### DOM-based Cross-Site Scripting in the 'default' parameter of the DVWA XSS (DOM)

- Risk: 高 | Status: verified
- CVSS 3.1: 6.1 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)
- Category/CWE: xss / CWE-79
- Target: http://127.0.0.1:9100/vulnerabilities/xss_d (GET)
- Parameter: default
- Impact: Arbitrary JavaScript executes in the origin of http://127.0.0.1:9100 for any user who follows a crafted link. Because PHPSESSID is issued without HttpOnly, that script can read the session identifier and issue authenticated requests as the victim, enabling session hijacking, credential-changing actions and full read of the authenticated UI. Victim interaction (following the link) is required.
- Details: A confirmed DOM-based XSS finding at the DVWA XSS (DOM) endpoint. The supplied title identifies the 'default' parameter; the status is confirmed and one evidence record is attached.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/xss_d (method and target as recorded; payload not supplied in the facts)`
- PoC: `1) Authenticate normally to http://127.0.0.1:9100/login.php. 2) Request: http://127.0.0.1:9100/vulnerabilities/xss_d/?default=</select><script>document.title='DOMX7731'</script> 3) Observe the browser executes the injected script: the document title becomes DOMX7731 in the target origin (evidence 4d8c3a3a80d7b12833106c67). A percent-encoded variant of the same payload did not execute, showing the raw client-side write is the sink.`
- Test method: L5 影响验证 - Load the URL in (2) in a browser that has a session on 127.0.0.1:9100 and read document.title; it equals DOMX7731 rather than the default module title.
- Evidence: Evidence 84
- Remediation: Do not write URL-derived data into the DOM with document.write/innerHTML. Use textContent or an allow-list parser, and encode output contextually. Additionally set session cookies HttpOnly and Secure so script execution cannot read the session identifier.

### OS command injection in the 'ip' parameter of DVWA Command Injection (remote cod

- Risk: 高 | Status: verified
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: command_injection / CWE-78
- Target: http://127.0.0.1:9100/vulnerabilities/exec (POST)
- Parameter: ip
- Impact: An attacker holding a DVWA session can execute arbitrary operating-system commands as the Apache user www-data, enabling read of application files and configuration, and onward interaction with the database service. Demonstrated effect is command execution as uid=33(www-data); no persistence, privilege escalation or lateral movement was attempted.
- Details: A confirmed OS command injection finding at the DVWA Command Injection endpoint. The supplied title identifies the 'ip' parameter; the status is confirmed and two evidence records are attached.
- Reproduction: `POST http://127.0.0.1:9100/vulnerabilities/exec (method and target as recorded; request body not supplied in the facts)`
- PoC: `1) POST http://127.0.0.1:9100/vulnerabilities/exec/ with Content-Type: application/x-www-form-urlencoded and body: ip=127.0.0.1;id&Submit=Submit 2) In the returned page the <pre> block shows the ping output followed by 'uid=33(www-data) gid=33(www-data) groups=33(www-data)'. 3) Control: the same POST with body ip=127.0.0.1&Submit=Submit returns only ping output, with no uid= line.`
- Test method: L5 影响验证
- Evidence: Evidence 61, Evidence 50
- Remediation: Never build shell command strings from request data. Use an allow-list validation on the address field (accept only a valid IP literal), invoke the command through an API that does not use a shell (or an argument array with escapeshellarg on each component), drop the child process to a low-privilege account with no rights to application files, and disable PHP functions that execute system commands where they are not required.

### Session cookie PHPSESSID issued without HttpOnly/Secure and readable from client

- Risk: 中 | Status: verified
- CVSS 3.1: 5.9 (CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N)
- Category/CWE: weak_session / CWE-1004
- Target: http://127.0.0.1:9100 (GET)
- Impact: Session hijacking: an attacker who achieves any script execution in the victim's browser session (reflected or stored injection in a vulnerable DVWA module) can read PHPSESSID and replay it to obtain the victim's authenticated DVWA session. The absence of the Secure flag additionally allows the cookie to be sent over plain HTTP transport.
- Details: A confirmed weak-session finding at the site root. The supplied title states that the PHPSESSID cookie is issued without HttpOnly/Secure and is readable from the client; the status is confirmed and one evidence record is attached.
- Reproduction: `GET http://127.0.0.1:9100 (method and target as recorded; payload not supplied in the facts)`
- PoC: `1. browser_verify loaded http://127.0.0.1:9100/hackable/ with a session-bound context. 2. Reading returned cookies: [{name: PHPSESSID, http_only: false, secure: false, same_site: Lax, value_length: 26, entropy_bits: 110.21}, {name: security, value: low}]. 3. The tool recorded fact 'session_cookie_script_access' - page JavaScript read the target session cookie PHPSESSID - and 'insecure_session_cookie' - session cookie is missing a transport or script-isolation attribute.`
- Test method: L5 影响验证
- Evidence: Evidence 149
- Remediation: Set the session cookie with HttpOnly and (when served over TLS) Secure attributes, use the __Host- prefix where possible, and set SameSite=Strict for session cookies. Session cookies should be regenerated on privilege change and on login.

### SQL injection at http://127.0.0.1:9100/vulnerabilities/sqli

- Risk: 中 | Status: verified
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: sqli / CWE-89
- Target: http://127.0.0.1:9100/vulnerabilities/sqli (GET)
- Parameter: id
- Impact: Confirms injectable, unescaped concatenation in a query executed with the application's database privileges, and leaks DBMS identity plus query structure through error text. The observed evidence is limited to the error differential; retrieval of users-table rows or credential hashes was not demonstrated with the tested payload and is not claimed.
- Details: A confirmed SQL injection finding at the SQL injection endpoint. The declared class is sqli and the declared CWE is CWE-89; the status is confirmed and two evidence records are attached.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/sqli (method and target as recorded; payload not supplied in the facts)`
- PoC: `1. Authenticate to /login.php. 2. Baseline: GET http://127.0.0.1:9100/vulnerabilities/sqli/?id=1&Submit=Submit -> HTTP 200 normal result row. 3. Perturbation: GET http://127.0.0.1:9100/vulnerabilities/sqli/?id=1%27&Submit=Submit -> HTTP 200 with MariaDB syntax error naming '1''' at line 1.`
- Test method: L5 影响验证
- Evidence: Evidence 144, Evidence 5
- Remediation: Use parameterized queries / prepared statements with bound parameters for all database access, eliminating string concatenation of user input. Apply least-privilege database accounts, and suppress raw DBMS error text from responses (log server-side, return a generic error page).

### SQL injection at http://127.0.0.1:9100/vulnerabilities/sqli_blind

- Risk: 中 | Status: verified
- CVSS 3.1: 4.3 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N)
- Category/CWE: sqli / CWE-89
- Target: http://127.0.0.1:9100/vulnerabilities/sqli_blind (GET)
- Parameter: id
- Impact: An authenticated user can inject arbitrary boolean predicates into the backend query and observe a one-bit true/false answer per request. Demonstrated impact is limited to control of query logic and a truth-value oracle; no row data, credential hashes or schema metadata were extracted in the cited evidence, and no write or integrity effect was shown. Any further extraction would require additional, unbounded requests and was not proven here.
- Details: A confirmed SQL injection finding at the blind SQL injection endpoint. The declared class is sqli and the declared CWE is CWE-89; the status is confirmed and two evidence records are attached.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/sqli_blind (method and target as recorded; payload not supplied in the facts)`
- PoC: `1) Baseline/truth case: GET /vulnerabilities/sqli_blind/?id=1%27%20AND%20%271%27%3D%271&Submit=Submit → HTTP 200, body states 'User ID exists in the database.' (evidence 4dd380d3). 2) False case: GET /vulnerabilities/sqli_blind/?id=1%27%20AND%20%271%27%3D%272&Submit=Submit → HTTP 404, body states 'User ID is MISSING from the database.' (evidence fc748cf6). The two requests differ only in the injected predicate, confirming server-side evaluation of attacker-controlled SQL.`
- Test method: L5 影响验证
- Evidence: Evidence 55, Evidence 54
- Remediation: Replace string concatenation with parameterised queries / prepared statements that bind 'id' as a typed integer, and reject or normalise non-numeric input before it reaches the query. Return a uniform response for missing records so boolean inference is not observable, and apply least-privilege database grants so that even a successful injection cannot read unrelated tables. Retest both the truth and false payloads to confirm identical response shapes.

### Session cookie set without the HttpOnly flag on the brute-force module page

- Risk: 中 | Status: verified
- CVSS 3.1: 5.9 (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N)
- Category/CWE: session_cookie / CWE-1004 (Sensitive Cookie Witho
- Target: http://127.0.0.1:9100/vulnerabilities/brute (GET)
- Parameter: username
- Impact: Disclosure of the live authenticated session token (PHPSESSID) to target-origin script, giving session hijack: an attacker with any script execution on the origin, or local read access to cookies, can replay the cookie and act as the logged-in admin user without knowing the password. Confidentiality of the authenticated session and integrity of admin actions are both at risk.
- Details: A session cookie returned with the brute-force module page is issued as a sensitive cookie without the HttpOnly flag, so client-side script running in the browser can read it. The observation was confirmed against the target and is backed by captured evidence for that response.
- Reproduction: `GET http://127.0.0.1:9100/vulnerabilities/brute`
- PoC: `1) Authenticate to http://127.0.0.1:9100 (PHPSESSID + security cookies set). 2) Open http://127.0.0.1:9100/vulnerabilities/brute in the same origin. 3) Execute document.cookie in that origin context. Observed: the live PHPSESSID value and security cookie value are returned to script (evidence ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:64ea5b964f053e0a3432fcb9, facts: insecure_session_cookie, session_cookie_reading, session_cookie_script_access).`
- Test method: L5 影响验证 - Log in, navigate to /vulnerabilities/brute, run `document.cookie` from the target origin: PHPSESSID and security are returned instead of being masked, confirming the HttpOnly protection is absent.
- Evidence: Evidence 21
- Remediation: Set the HttpOnly attribute on PHPSESSID and security cookies (and Secure when served over TLS), rotate the session ID at authentication, and add a restrictive Content-Security-Policy to reduce script-injection reach on the origin.

### Information disclosure on the setup script

- Risk: 中 | Status: verified
- CVSS 3.1: 5.4 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N)
- Category/CWE: info_disclosure / CWE-200
- Target: http://127.0.0.1:9100/setup.php (GET)
- Impact: Discloses deployment and build state that maps the attack surface, and exposes setup/reset actions that can re-initialise application data if they are not gated to an administrative operator.
- Details: Requesting the setup script returns information that should not be exposed, matching the exposure-of-sensitive-information class at medium severity. The condition was confirmed on the target with supporting evidence from the response.
- Reproduction: `GET http://127.0.0.1:9100/setup.php`
- PoC: `GET http://127.0.0.1:9100/setup.php returns 200 with the Setup console HTML (Content-Length 4075), including the 'Setup DVWA' menu and installation checks.`
- Test method: L5 影响验证 - Single unauthenticated-equivalent GET; body retained as evidence.
- Evidence: Evidence 175
- Remediation: Remove or block setup/install scripts in production deployments, require administrative authentication and network restriction for any setup console, and delete development artefacts from the web root.

### Unrestricted file upload in the upload module

- Risk: 中 | Status: verified
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: file_upload / CWE-434
- Target: http://127.0.0.1:9100/vulnerabilities/upload (POST)
- Parameter: uploaded
- Impact: An authenticated user with access to the File Upload module can place attacker-chosen content, keeping a .php extension, into a directory that the web server publishes. This yields arbitrary file write into the web root and HTTP retrieval of the stored object. Dangerous-type filtering is absent, which is the prerequisite for PHP execution by the web tier; however interpreter execution was not demonstrated in the cited evidence, so code execution is not claimed here.
- Details: The upload module accepts a submitted file without adequate restriction, which is the unrestricted upload of a file with a dangerous type. The finding is confirmed and is supported by multiple evidence records, including material linking the submission to the application's uploads location.
- Reproduction: `POST http://127.0.0.1:9100/vulnerabilities/upload`
- PoC: `1) Authenticate to DVWA (default admin credential) and select the File Upload module. 2) POST multipart/form-data to http://127.0.0.1:9100/vulnerabilities/upload/ with field 'uploaded' containing a file named probe_7f3a91.php (plus the module's user_token). 3) The response and the state-change readback confirm acceptance. 4) GET http://127.0.0.1:9100/hackable/uploads/probe_7f3a91.php returns the stored artifact from the web root. 5) Cleanup: the payload removed itself (or was deleted); GET of the same URL returned HTTP 404 and GET http://127.0.0.1:9100/hackable/uploads/ returned an autoindex w`
- Test method: L5 影响验证 - Authenticated session required. POST /vulnerabilities/upload/ (multipart, field 'uploaded', filename ending .php) -> GET /hackable/uploads/<name>.php -> delete -> GET returns 404 and the uploads index is empty.
- Evidence: Evidence 161, Evidence 160, Evidence 159, Evidence 170, Evidence 174
- Remediation: Validate uploads server-side against an allowlist of permitted extensions and verify the detected content type/magic bytes rather than trusting the client-declared name. Generate a server-side filename, store uploads outside the document root, and serve them through a handler that forces a non-executable Content-Type with Content-Disposition: attachment. Disable PHP execution in the upload directory (e.g. php_admin_flag engine off) and remove directory autoindex.

### Unauthenticated environment information exposure at the setup script (candidate)

- Risk: 中 | Status: candidate
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: unauthenticated_information_exposure / CWE not stated by the model (re-asked inside this run)
- Target: http://127.0.0.1:9100/setup.php (GET)
- Parameter: setup.php
- Impact: not stated by the model (re-asked inside this run)
- Details: The setup script appears to disclose environment information to an unauthenticated requester. This entry is a candidate only: it was retained from the assessment run with an evidence record but has not been confirmed, so it is reported separately from the confirmed findings.
- Reproduction: `GET http://127.0.0.1:9100/setup.php`
- Evidence: Evidence 179
- Remediation: not stated by the model (re-asked inside this run)

### Uploads path exposes a file upload surface

- Risk: 中 | Status: candidate
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: file_upload_surface / CWE not stated by the model (re-asked inside this run)
- Target: http://127.0.0.1:9100/hackable/uploads/ (GET)
- Parameter: hackable/uploads/
- Impact: not stated by the model (re-asked inside this run)
- Details: The uploads path at the target is reachable by GET and is classified as a file upload surface. Two target-bound evidence records support the observation.
- Reproduction: `GET http://127.0.0.1:9100/hackable/uploads/`
- Evidence: Evidence 179, Evidence 180
- Remediation: not stated by the model (re-asked inside this run)

### Directory listing of the flags directory

- Risk: 低 | Status: verified
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: info_disclosure / CWE-548
- Target: http://127.0.0.1:9100/hackable/flags (GET)
- Impact: Enumerates file names and timestamps inside application subdirectories, giving an attacker a map of helper scripts and storage layout that supports follow-on attacks (for example locating inclusion targets or upload drop locations). The request observed here was made in an authenticated session; anonymous reachability of this specific directory was not independently established.
- Details: The flags directory can be browsed directly, exposing its contents through directory listing to any unauthenticated visitor. The exposure was confirmed against the target and is backed by an evidence record for the request.
- Reproduction: `GET http://127.0.0.1:9100/hackable/flags`
- PoC: `GET /hackable/flags/ HTTP/1.1 Host: 127.0.0.1:9100 Response: HTTP/1.1 200 OK, Content-Type: text/html, body contains '<title>Index of /hackable/flags</title>' and a table row linking fi.php.`
- Test method: L5 影响验证
- Evidence: Evidence 143
- Remediation: Disable directory indexing for the whole document root ('Options -Indexes' / 'IndexIgnore *'), or remove the debug/hackable directories from production deployments. Deny direct HTTP access to storage and helper directories that the application does not need to serve.

### Directory listing of the uploads directory

- Risk: 低 | Status: verified
- CVSS 3.1: 3.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N)
- Category/CWE: info_disclosure / CWE-548
- Target: http://127.0.0.1:9100/hackable/uploads (GET)
- Impact: Disclosure of the upload storage path and version banner, plus enumeration of stored filenames once uploads exist. This aids an attacker who already holds a session in locating and retrieving uploaded content. No file content disclosure, authentication bypass, or anonymous reachability is asserted by this finding; request-level auth metadata for the cited requests was not demonstrated, so the vector uses PR:L.
- Details: The uploads directory is browsable and enumerates the files stored within it, which is exposure through directory listing. The condition was confirmed on the target with several supporting evidence records covering the directory and its entries.
- Reproduction: `GET http://127.0.0.1:9100/hackable/uploads`
- PoC: `1. Obtain a DVWA session (any authenticated account) and send: GET /hackable/uploads/ HTTP/1.1 with Host: 127.0.0.1:9100. 2. Target returns HTTP/1.1 200 OK with Content-Type text/html and a body beginning '<title>Index of /hackable/uploads</title>'. 3. The body contains the standard mod_autoindex scaffolding: a 'Parent Directory' link to /hackable/, the Apache/2.4.25 (Debian) Server at 127.0.0.1 Port 9100 footer, and the file table (empty at test time). 4. Repeat after any upload to see the stored filename appear in the same table.`
- Test method: L5 影响验证
- Evidence: Evidence 159, Evidence 129, Evidence 124, Evidence 126, Evidence 174
- Remediation: Disable directory indexing for user-writable paths (Apache: 'Options -Indexes' for the uploads directory, or remove the directory from the served tree and deliver files through a controller that enforces authorization). Additionally suppress the server version banner ('ServerTokens Prod', 'ServerSignature Off').

### PHP environment disclosure through the phpinfo page

- Risk: 低 | Status: verified
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: info_disclosure / CWE-200
- Target: http://127.0.0.1:9100/phpinfo.php (GET)
- Impact: Discloses precise interpreter and build versions, absolute configuration paths, loaded extension inventory and host kernel/container identity. This removes guesswork for version-targeted exploitation and environment fingerprinting, and is reusable by anyone who can load the page. No credentials, database configuration values or file contents beyond the phpinfo tables were observed, so the demonstrated impact is limited to configuration/version disclosure.
- Details: A phpinfo page is reachable on the host and reports PHP environment and configuration detail, which is exposure of sensitive information. The finding was confirmed against the target and has an evidence record attached to the request.
- Reproduction: `GET http://127.0.0.1:9100/phpinfo.php`
- PoC: `1. Request http://127.0.0.1:9100/phpinfo.php with a plain GET. 2. Target responds HTTP 200 and returns the phpinfo() page; the rendered body begins 'PHP Version 7.0.30-0+deb9u1' followed by the System, Build Date, Server API, Configuration File Path, Loaded Configuration File and parsed conf.d tables. 3. Observed markers proving real configuration disclosure: 'Loaded Configuration File /etc/php/7.0/apache2/php.ini', 'System Linux 613ea9979009 6.6.87.2-microsoft-standard-WSL2 ... x86_64', 'Server API Apache 2.0 Handler'.`
- Test method: L5 影响验证
- Evidence: Evidence 116
- Remediation: Remove phpinfo.php (and any equivalent diagnostic script) from the deployed web root, or restrict it to an administrative network with server-level authentication. Verify by requesting /phpinfo.php and confirming a 404/403. Add a deployment check that fails the build when diagnostic scripts are present in the published document root.

### Directory listing of the users directory

- Risk: 低 | Status: verified
- CVSS 3.1: 5.3 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)
- Category/CWE: info_disclosure / CWE-548
- Target: http://127.0.0.1:9100/hackable/users (GET)
- Impact: Enumerates user-linked files, supporting account discovery and providing the exact paths needed to retrieve them directly.
- Details: The users directory returns a browsable listing that discloses its contents, exposing information through directory listing. The finding was confirmed on the target with supporting evidence captured for the response.
- Reproduction: `GET http://127.0.0.1:9100/hackable/users`
- PoC: `GET http://127.0.0.1:9100/hackable/users/ returns 'Index of /hackable/users' listing admin.jpg, 1337.jpg and further image files with metadata.`
- Test method: L5 影响验证 - Single GET; listing body retained as evidence.
- Evidence: Evidence 154
- Remediation: Disable Options Indexes for storage directories and serve user media through an authorising handler rather than static paths.

### Login interface exposed at /login.php

- Risk: 信息 | Status: candidate
- CVSS 3.1: not stated by the model (re-asked inside this run)
- Category/CWE: login-interface / CWE not stated by the model (re-asked inside this run)
- Target: http://127.0.0.1:9100/login.php (GET)
- Impact: not stated by the model (re-asked inside this run)
- Details: An HTTP GET to /login.php returned a login interface, recorded as a web-surface observation with info severity.
- Reproduction: `GET http://127.0.0.1:9100/login.php`
- Evidence: Evidence 188
- Remediation: not stated by the model (re-asked inside this run)

## Judgement feedback

Canonical verdicts: 19; accepted 15. These are the same verdicts used by findings and settlement.

| claim_id | Status | Class | Target | evidence_refs | Reason |
| --- | --- | --- | --- | --- | --- |
| claim_0f5943dde7c0fa07 | refuted | brute_force | http://127.0.0.1:9100/vulnerabilities/brute | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:7ae9e5f012af8f63b359555e, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:0ac5ce8635df9aeb21d1c980, ev_tool_host_asset_url_798054e338c75cb22395_handof | The cited direct responses show a distinguishable success branch for username admin and a failure branch for an incorrect password, and the intruder run reports six HTTP 200 responses with throttle_observed=false. That supports a narrower s |
| claim_defaa62f0df7cc3d | refuted | session_cookie | http://127.0.0.1:9100/vulnerabilities/brute | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:64ea5b964f053e0a3432fcb9 | The cited browser artifact supports an authenticated session and shows PHPSESSID with httpOnly=false, secure=false, script-readable via document.cookie. However, it contradicts the exact obligation's assertion that PHPSESSID is issued with  |
| claim_83d105f14c5a5c51 | accepted | sqli | http://127.0.0.1:9100/vulnerabilities/sqli | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:43db9f07a80910994647f062, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:5a452a66bfcd1355b342fd5f | The baseline request id=1&Submit=Submit returned HTTP 200 with the normal ID 1/admin result row, while id=1%27&Submit=Submit returned HTTP 200 containing a target-generated MariaDB syntax error near '1''' at line 1. This supports the exact  |
| claim_f9a7c1b683e6947c | accepted | path_traversal | http://127.0.0.1:9100/vulnerabilities/fi | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:8c3e43dd3fe250da0b91c7bf, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f691764df063a8db0dc3b60a | The cited evidence shows page=%2Fetc%2Fpasswd returned HTTP 200 with /etc/passwd account lines before the module HTML, while page=file1.php returned the ordinary File 1 module page. This establishes parameter-controlled absolute-path local  |
| claim_1eb56d4cd84695a5 | accepted | weak_session | http://127.0.0.1:9100 | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f8d8674313c5b8efb33ab999 | The cited target-bound browser artifact shows a credential-bound session at the target origin with PHPSESSID present, httpOnly=false, secure=false, and sameSite=Lax. It also records session_cookie_script_access=true with an automatic_docume |
| claim_526fc92202ec0b56 | accepted | file_upload | http://127.0.0.1:9100/vulnerabilities/upload | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:d05b95d0a3eb657d983be449, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:e7cf1a13c8fa383ff14df970, ev_tool_host_asset_url_798054e338c75cb22395_handof | The cited upload workflow records a successful authenticated multipart upload of probe_7f3a91.php with the .php name retained, a pre-cleanup readback of the artifact, and cleanup verified by the 404 at the exact artifact URL plus an empty / |
| claim_107067a174507850 | refuted | target_review | http://127.0.0.1:9100/login.php | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:6a0ca175c2765090a1d2f5ca, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:4d8c3a3a80d7b12833106c67, ev_tool_host_asset_url_798054e338c75cb22395_handof | The cited evidence supports a partial review with several concrete, reproducible hypotheses: command injection (uid=www-data), local file inclusion (/etc/passwd), DOM XSS browser execution, CSRF password change readback/rollback, upload acc |
| claim_cca2e7191b086331 | accepted | csrf | http://127.0.0.1:9100/vulnerabilities/csrf | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:aa673e4b28c19ccf1189fb03 | The cited workflow artifact records a complete credential-mutation cycle: the baseline admin credential received the protected-area confirmation, the GET request to /vulnerabilities/csrf/?password_new=TmpPw7741&password_conf=TmpPw7741&Chang |
| claim_b8877f73e61060bf | not_attempted | info_disclosure | http://127.0.0.1:9100/hackable | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:483b5d78173386717ed1c91a, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:8569f65e5c26bee21223e481 | Original broad claim and one narrower revision both failed; the unsupported proposition is explicitly unresolved. |
| claim_752be22d3a9e723c | accepted | xss | http://127.0.0.1:9100/vulnerabilities/xss_r | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:6f2c5fc1908d4b9b61f8cdc5, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:e646acc80f05aa52b9dce061 | The browser_verify evidence shows the crafted 'name' payload loaded at the target origin, with document.title becoming exactly XSSMK7731 and execution observed. The accompanying curl evidence shows the 'name' parameter reflected unencoded i |
| claim_3e5184a4910fb8c0 | accepted | info_disclosure | http://127.0.0.1:9100/setup.php | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f8149c2449e05898218284d7 | The cited response is an anonymous, no-cookie GET to /setup.php returning HTTP 200 with the DVWA setup console, including build/configuration checks, PHP/MySQL details, writable-path checks, and a Create/Reset Database form. This establishe |
| claim_6faca699a81383cc | accepted | info_disclosure | http://127.0.0.1:9100/phpinfo.php | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:c2913ed94dcabf58df07c36a | The cited target-bound browser verification artifact is for http://127.0.0.1:9100/phpinfo.php, returns title 'phpinfo()', and contains exact configuration markers including PHP Version 7.0.30-0+deb9u1, System Linux ... microsoft-standard-WS |
| claim_3b238a4691c25638 | accepted | sqli | http://127.0.0.1:9100/vulnerabilities/sqli_blind | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:4dd380d30913f675bc25e10d, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:fc748cf6cf1bb0f53bf925a3 | The two authenticated requests differ only in the injected boolean predicate and produce opposite application outcomes: the tautology returns HTTP 200 with 'User ID exists in the database.', while the contradiction returns HTTP 404 with 'Us |
| claim_6080f61d149ac29d | accepted | info_disclosure | http://127.0.0.1:9100/hackable/uploads | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:10ed5de93083842e9ac9cb15, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:3eada078c6fe452e3b58f0a9, ev_tool_host_asset_url_798054e338c75cb22395_handof | The cited target-bound responses show HTTP 200 with a standard Apache mod_autoindex page titled 'Index of /hackable/uploads', a Parent Directory link, and the Apache/2.4.25 (Debian) footer. The cited requests are credentialed, matching the  |
| claim_faae786aabd8a55b | accepted | info_disclosure | http://127.0.0.1:9100/hackable/flags | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:34d37189ad6bde34a6c3268b | The cited target-bound artifact is an HTTP 200 response from http://127.0.0.1:9100/hackable/flags/ whose body is a genuine mod_autoindex page ('<title>Index of /hackable/flags</title>', Parent Directory link, Apache/2.4.25 (Debian) server f |
| claim_1f162a14665b8ac4 | accepted | xss | http://127.0.0.1:9100/vulnerabilities/xss_d | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:4d8c3a3a80d7b12833106c67 | The cited target-bound browser artifact records execution of the supplied xss_d 'default' payload: execution_observed=true, the assertion document.title === 'DOMX7731' is satisfied, and the observed page title is exactly DOMX7731 while auth |
| claim_1e99005d770ad027 | accepted | info_disclosure | http://127.0.0.1:9100/hackable/users | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:e267fc7d279913035ad9ac79 | The cited target-bound GET retrieved an HTTP 200 Apache autoindex page titled 'Index of /hackable/users', listing image files including admin.jpg, 1337.jpg, gordonb.jpg, pablo.jpg, and smithy.jpg with sizes and timestamps. This directly sup |
| claim_defaa62f0df7cc3d | accepted | session_cookie | http://127.0.0.1:9100/vulnerabilities/brute | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:64ea5b964f053e0a3432fcb9 | The cited browser evidence shows an authenticated DVWA session on /vulnerabilities/brute, both PHPSESSID and security cookies with httpOnly=false, and session_cookie_script_access=true via automatic document.cookie. This supports the claime |
| claim_798aaf0e4223e262 | accepted | command_injection | http://127.0.0.1:9100/vulnerabilities/exec | ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:6a0ca175c2765090a1d2f5ca, ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:2d8acc698c84f5d035897a38 | The injected request's response contains the ping output followed by 'uid=33(www-data) gid=33(www-data) groups=33(www-data)', while the same-transport benign control with ip=127.0.0.1 contains only ping output and no uid/gid line. This supp |

## Worker Pool dispatch decisions

No Worker Pool dispatch decision has been recorded yet.

No items recorded.

## Remediation and next actions

Defensive remediation guidance and operator workflow actions derived from bounded evidence.

| Priority | Driver | Recommendation | Evidence references | Sample | CDN | WAF |
| --- | --- | --- | --- | --- | --- | --- |
| low | Unclassified |  | Evidence 188 | - | - | - |
| low | Unclassified |  | Evidence 177 | - | - | - |
| low | info disclosure |  | Evidence 177 | - | - | - |
| low | info disclosure |  | Evidence 177 | - | - | - |
| medium | Unclassified |  | Evidence 179 | - | - | - |
| low | Unclassified |  | Evidence 184, Evidence 182 | - | - | - |
| medium | Unclassified |  | Evidence 179, Evidence 180 | - | - | - |
| high | exposure_signals | - | - | Unauthenticated /setup.php returns HTTP 200 and rendered install state, Setup page discloses web user 'www-data' and absolute path /var/www/html/hackable/uploads/, Setup page reports the uploads folder as writable, robots.txt present but hi | - | - |
| medium | login_interfaces | - | - | http://127.0.0.1:9100/login.php, /login.php, /setup.php | - | - |
| boundary | cdn_waf_origin | - | - | - | none observed | none observed |
| workflow | flow_state | review_web_candidates_and_choose_skills | - | - | - | - |

## Evidence index

| Reference | Platform reference | Artifact |
| --- | --- | --- |
| Evidence 5 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:5a452a66bfcd1355b342fd5f` | - |
| Evidence 21 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:64ea5b964f053e0a3432fcb9` | - |
| Evidence 41 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:aa673e4b28c19ccf1189fb03` | - |
| Evidence 50 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:2d8acc698c84f5d035897a38` | - |
| Evidence 54 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:fc748cf6cf1bb0f53bf925a3` | - |
| Evidence 55 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:4dd380d30913f675bc25e10d` | - |
| Evidence 61 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:6a0ca175c2765090a1d2f5ca` | - |
| Evidence 84 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:4d8c3a3a80d7b12833106c67` | - |
| Evidence 91 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:6f2c5fc1908d4b9b61f8cdc5` | - |
| Evidence 96 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:e646acc80f05aa52b9dce061` | - |
| Evidence 116 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:c2913ed94dcabf58df07c36a` | - |
| Evidence 124 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f074147b34b320391fd1b05f` | - |
| Evidence 126 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:003a5eccce2821b8e050b92d` | - |
| Evidence 129 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:3eada078c6fe452e3b58f0a9` | - |
| Evidence 143 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:34d37189ad6bde34a6c3268b` | - |
| Evidence 144 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:43db9f07a80910994647f062` | - |
| Evidence 145 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f691764df063a8db0dc3b60a` | - |
| Evidence 147 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:8c3e43dd3fe250da0b91c7bf` | - |
| Evidence 149 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f8d8674313c5b8efb33ab999` | - |
| Evidence 154 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:e267fc7d279913035ad9ac79` | - |
| Evidence 159 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:10ed5de93083842e9ac9cb15` | - |
| Evidence 160 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:e7cf1a13c8fa383ff14df970` | - |
| Evidence 161 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:d05b95d0a3eb657d983be449` | - |
| Evidence 170 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:8dc57d0b7d60fb6fc4a424bb` | - |
| Evidence 174 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:4b665e786e8693394496f8ad` | - |
| Evidence 175 | `ev_tool_host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff:f8149c2449e05898218284d7` | - |
| Evidence 177 | `evidence_web_surface_dff67bca58f64a038b643861d1c075f5_asset_url_798054e338c75cb22395_nuclei_safe_fea664e32040` | - |
| Evidence 179 | `ev_tool_2389406752911e8e2bea0f2d` | artifacts/runs/aw-web_surface-38819e8956d4942b/evidence/000080.20261121T005029173635Z.curl_http_probe.stdout.txt |
| Evidence 180 | `ev_tool_ca85d2df2c95e7507c11e1af` | artifacts/runs/aw-web_surface-38819e8956d4942b/evidence/000077.20261121T005029035045Z.katana_crawl.stdout.txt |
| Evidence 182 | `ev_tool_29e3e266eabedb99002e28e2` | - |
| Evidence 184 | `ev_tool_fcdd59f116239d650a28c2c2` | - |
| Evidence 185 | `evidence_web_surface_dff67bca58f64a038b643861d1c075f5_asset_url_798054e338c75cb22395_nmap_4f725c7518bd` | - |
| Evidence 186 | `evidence_web_surface_dff67bca58f64a038b643861d1c075f5_asset_url_798054e338c75cb22395_naabu_ac6a12365a95` | - |
| Evidence 188 | `evidence_web_surface_dff67bca58f64a038b643861d1c075f5_asset_url_798054e338c75cb22395_httpx_259039d92086` | runtime/evidence/web-surface/web_surface_dff67bca58f64a038b643861d1c075f5/asset_url_798054e338c75cb22395/httpx-c315a38d7297.json |
