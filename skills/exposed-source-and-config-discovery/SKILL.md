---
name: exposed-source-and-config-discovery
description: "Probe approved web targets for accidentally exposed source repositories, version-control metadata, environment/config files, backups, API documentation and management endpoints (.git/.svn/.env/.bak/swagger/actuator), then validate what sensitive data or attack surface each exposure reveals. Use after initial web surface assessment to find high-value, low-noise information disclosure."
tags:
  - content-discovery
  - git-exposure
  - info-disclosure
  - config-exposure
  - swagger
applies_to:
  vulnerability_families:
    - info-disclosure
    - content-discovery
    - security-misconfiguration
  asset_types:
    - url
    - service
risk: safe_mode
---

# Exposed Source / Config Discovery

## When to Use

- Stage 1 completed basic content discovery but you need deeper coverage of common low-hanging fruit on web targets (typical for education/government portals that were deployed from development artifacts).
- You want to locate API documentation, management endpoints or leaked configuration before starting validation.

## When NOT to Use

- Do not download large repository archives or entire source trees; only probe metadata files and small documented files needed to confirm exposure.
- Do not use discovered credentials to access out-of-scope systems.
- If the target's terms/robots explicitly forbid scanning these paths, record the policy and stop.

## Workflow

### 1. Probe version-control metadata

Use `curl_http_probe` (and ffuf-style wordlists when available) for:

- `/.git/HEAD`, `/.git/config`, `/.git/refs/` — presence proves a live repository.
- `/.svn/entries`, `/.svn/wc.db`, `/.hg/store` — legacy VCS exposure.
- `/.DS_Store`, `/.htaccess`, `/.gitignore` — supporting artifacts.

For `.git`: if `HEAD` and `config` are readable, check for a packed objects directory hint and record the branch/repo identity. Do not attempt full `git clone` of the exposed repo unless the operator explicitly approves deeper extraction; the exposure itself is already a finding.

### 2. Probe environment/config and backup files

Wordlist families:

- Environment: `/.env`, `/.env.production`, `/config.php`, `/application.yml`, `/settings.py`, `/web.config`, `/wp-config.php.bak`.
- Backups: `/.bak`, `/backup.zip`, `/site.tar.gz`, `/www.zip`, `/db.sql`, `*.sql.gz`, `/.old`, `/public/backup/`.
- API docs and management: `/swagger-ui.html`, `/swagger.json`, `/openapi.json`, `/api-docs`, `/actuator`, `/actuator/env`, `/actuator/health`, `/graphql`.

For each hit, record status, content-type, first N lines (redacted), and whether it contains secrets (keys/tokens/DB credentials — redact before persisting).

### 3. Validate sensitivity

Classify each exposure:

- **Source metadata**: repo identity, branch, commit hints → enables targeted credential-leak search and version→CVE mapping.
- **Configuration**: DB connection strings, API keys, internal hostnames → high-value finding; pair with `credential-leak-search` for public confirmation, and record as sensitive-data exposure.
- **API docs**: endpoint inventory → feed `web_existence_validation` channels directly.
- **Management endpoints**: actuator/phpinfo/status pages → security-misconfiguration candidate.

### 4. Record evidence

Each finding must carry:

- exact URL, HTTP status, content-type;
- artifact path with the first lines captured (secrets redacted);
- classification (source/config/docs/management) and sensitivity level;
- whether it is reachable without authentication.

## Safety Rules

- Probe small metadata files only; do not bulk-download repositories or backups.
- Redact every secret before storing in artifacts, events or chat.
- `.git`/`.env`/backup exposure is a finding by itself; do not expand it into full source extraction or credential reuse without an operator gate.
