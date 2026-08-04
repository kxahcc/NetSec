---
source_id: owasp.api-security-top10
title: OWASP API Security Top 10 (2023) Testing Reference
source_type: builtin
status: active
trust_level: builtin_reviewed
version: "1.0"
summary: API-specific risk categories, common root causes, and observation-level testing pointers for OWASP API Security Top 10 2023.
tags: [api, owasp, security, top10, testing]
applies_to:
  services: [api, rest, graphql, websocket]
  vulnerability_families: [api-security, bolaa, broken-function-level-authz, unauthenticated-resource, broken-object-level-authz, resource-exhaustion, ssrf]
  stages: [web_surface_assessment, safe_validation, validation]
---

# OWASP API Security Top 10 (2023) Testing Reference

This is an observation-level reference for API attack surface testing. It is not
a checklist that replaces target-specific authorization; every test stays
inside the approved scope and the active risk mode.

## API01:2023 Broken Object Level Authorization (BOLA)

- Risk: object IDs (numeric, UUID, base64) are used directly without ownership checks.
- Observe: map ID-style parameters in GET/PATCH/DELETE requests; test with a second low-privilege context when the operator provides one.
- Related CWE: CWE-639, CWE-284.

## API02:2023 Broken Authentication

- Risk: weak login flows, predictable tokens, missing lockout, JWT confusion.
- Observe: token lifetime, password reset flow, session fixation, JWT header/claim tampering (`attack-jwt` skill).
- Related CWE: CWE-287, CWE-798.

## API03:2023 Broken Object Property Level Authorization

- Risk: mass assignment / over-posting; API accepts extra object properties that change role, price, or owner.
- Observe: JSON body mass assignment attempts on PUT/PATCH endpoints (WSTG-INPV-20).
- Related CWE: CWE-915, CWE-639.

## API04:2023 Unrestricted Resource Consumption

- Risk: unbounded pagination, expensive GraphQL queries, missing rate limits.
- Observe: large page/per_page values, GraphQL introspection depth/aliases, slow endpoints.
- Related CWE: CWE-770, CWE-400.

## API05:2023 Broken Function Level Authorization

- Risk: admin endpoints reachable without role checks; HTTP method confusion (GET vs POST) bypasses authorization.
- Observe: enumerate admin/management endpoints and test them with the authenticated normal user context if provided.
- Related CWE: CWE-285, CWE-862.

## API06:2023 Unrestricted Access to Sensitive Business Flows

- Risk: business-critical flows (purchases, transfers, quota changes) lack rate/abuse controls.
- Observe: identify state-changing flows and check for automation guards (anti-bot, CAPTCHA, rate limit).
- Related CWE: CWE-799, CWE-770.

## API07:2023 Server-Side Request Forgery

- Risk: URL/file/fetch parameters are passed to server-side requests.
- Observe: probe URL-like parameters and file imports with safe markers (see `attack-ssrf` skill); use DNS/callback channels only when configured.
- Related CWE: CWE-918.

## API08:2023 Security Misconfiguration

- Risk: verbose errors, unhandled HTTP methods, missing security headers, CORS misconfiguration, default credentials.
- Observe: OPTIONS responses, error bodies, CORS preflight behavior, security headers.
- Related CWE: CWE-16, CWE-942.

## API09:2023 Improper Inventory Management

- Risk: old/undocumented API versions still exposed (v1, /api/old, staging hosts).
- Observe: version discovery, Swagger/OpenAPI endpoints, retired hosts in DNS/asset data.
- Related CWE: CWE-1059.

## API10:2023 Unsafe Consumption of APIs

- Risk: the API trusts third-party service responses (webhooks, integrations) without validation.
- Observe: webhook URLs, callback parameters, and server-to-server trust assumptions.
- Related CWE: CWE-20.

## Testing Notes

- Start with `browser_challenge_solve` when the API is behind an anti-bot challenge, then replay cookies into `curl_http_probe`/`httpx_probe`.
- GraphQL endpoints: test introspection, field suggestions, aliases, batching, and auth bypass (`attack-graphql` skill).
- WebSocket APIs: test origin validation and message injection (`attack-websocket` skill).
- A finding is reported only with evidence: request/response pairs, status codes, and object-level impact.
