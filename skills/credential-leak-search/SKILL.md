---
name: credential-leak-search
description: "Search public sources (GitHub, gists, paste-like OSINT feeds) for credentials, API keys, .env files and internal configuration accidentally published for an approved target organization/domain, then validate recency and relevance before any single authorized login attempt. Use when an approved target is blocked behind a login wall or authentication boundary and no operator credentials are available."
tags:
  - osint
  - credential-leak
  - authentication
  - github-dork
  - info-disclosure
applies_to:
  vulnerability_families:
    - credential-leak
    - auth
    - info-disclosure
    - osint
  asset_types:
    - root_domain
    - subdomain
    - url
    - service
risk: safe_mode
---

# Credential / Secret Leak Search

## When to Use

- An approved target is blocked by a login/authentication wall and the operator has not supplied working credentials.
- The engagement is an authorized red-team / pentest where public credential leakage is in scope (typical for education, government and enterprise targets whose staff publish internal code).
- Stage 1 recorded a login interface or SSO endpoint, and access to authenticated surfaces (IDOR, sensitive data, admin APIs) would materially improve test coverage.
- You need a non-destructive "way in" and have exhausted obvious unauthenticated channels.

## When NOT to Use

- Do not use leaked credentials against a target that is not explicitly approved in this engagement.
- Do not perform credential stuffing, password spraying, or large-scale login attempts. At most ONE authorized login attempt per validated credential pair is permitted, and only after the operator gate approves that attempt.
- Do not purchase or ingest data from commercial breach databases; only public sources (GitHub public code, gists, public paste feeds available through approved OSINT connectors) are allowed.
- Do not search for credentials of unrelated third parties or use them to pivot outside the approved scope.
- If the target has a public bug-bounty/VDP policy that forbids credential use, stop and record the policy instead.

## Workflow

### 1. Record the authentication wall

Before searching, persist the reason this skill applies:

- Approved target(s) and login/SSO URLs from `web_assessment.login_interfaces` / `admin_interfaces`.
- The exact auth wall behavior observed (HTTP status, redirect to SSO, "login required" API response).
- Which authenticated surface would be tested next if access succeeds (e.g. student/teacher account data, admin panel, internal API).

Evidence refs for this step come from the existing Stage 1 assessment; do not re-run probes just to fill this section.

### 2. Search GitHub public code (primary)

Use `online_search` with domain-anchored queries, and use the `external_mcp:github-security` code/commit search tools once they are approved and enabled (discover exact tool names with `tool_detail` on the MCP server catalog).

Recommended dork families (always anchor to the target root domain or unique org identifier):

- Config files: `"<root-domain>" ".env"` , `"<root-domain>" "config.php"` , `"<root-domain>" "application.yml"` , `"<root-domain>" "settings.py"`
- Secrets: `"<root-domain>" "password"` , `"<root-domain>" "api_key"` , `"<root-domain>" "secret"` , `"<root-domain>" "token"` , `"<root-domain>" "BEGIN PRIVATE KEY"` , `"<root-domain>" "JDBC"` , `"<root-domain>" "mongodb+srv"`
- Account pairs: `"<root-domain>" "username" "password"` , `"<root-domain>" "@<mail-domain>" "password"`
- Accidental commits: `"<root-domain>" "git config user"` or search commit diffs when the connector supports it.

For an education target, also search the university's distinctive identifiers: English/Chinese org names, `.edu.cn` host suffixes, student-mail domain, and well-known internal system names observed in Stage 1 (e.g. a portal name, SSO realm, or app prefix) — but keep every query scoped to the approved domain.

### 3. Search public gist/paste/OSINT feeds (secondary)

If the `osint` MCP connector exposes paste or public-feed search, run the same anchored queries there. Public snippets are lower confidence than repository code and must pass the same recency/relevance validation.

### 4. Validate each candidate

For every hit that contains a plausible credential, record and score it:

- **Recency**: commit/upload date within roughly the last 1-3 years (older credentials usually fail and are not worth an attempt); prefer the newest version of the same file.
- **Belonging**: the repository/account/email domain must belong to the target organization, or the file must reference the target's own systems. Public dumps of random users are out of scope.
- **Pair completeness**: username/email + password, or a token/key with the service it belongs to.
- **Deployment match**: the leaked URL/hostname should match a live approved target (e.g. `api.<root-domain>`), not a stale staging host outside scope.
- **Risk check**: do not use credentials that look like a honeypot, or that point at a third-party SaaS account (e.g. a corporate GitHub account) unless that account itself is an approved target.

Keep a candidate table with `source_url`, `repo/commit`, `file_path`, `date`, `matched_terms`, and a `redacted_snippet` (mask all but the first 2 and last 2 characters of any secret).

### 5. Single authorized login attempt (gated)

- Before any login attempt, create an `ActionRequest` / high-risk gate through the normal interaction channel: the operator must approve using a specific leaked credential against the approved target.
- If approved, perform exactly one login via `curl_http_probe` (or browser if the login uses JS) and record:
  - HTTP status and redirect;
  - session cookie set;
  - whether the authenticated surface became reachable.
- Do not loop passwords, do not chain multiple accounts, and stop immediately if the target shows rate limiting or account lockout signals.
- If the attempt fails, treat the leak as a low-confidence finding (or a false positive) and do not retry the same credential.

### 6. Record evidence and value

Every finding is a *candidate* until validated:

- `evidence_required`: source URL, commit/upload date, file path, matched terms, redacted snippet, validation attempt result.
- If the credential works, the finding upgrades only through the Evidence Judge with the login proof (session cookie + authenticated response).
- Do not store plaintext secrets in artifacts, events, or chat text; store redacted forms and the artifact reference to the raw public source.

## Safety Rules

- Public OSINT only; never purchase or scrape private breach data.
- One approved login attempt per credential; no stuffing, spraying, or OTP guessing.
- Stay inside the approved scope: a leaked credential for an out-of-scope host is reported as a finding but never used.
- Redact secrets in all persistent records and reports.
- If you discover a live leaked credential, include a responsible-disclosure note in the final report.
