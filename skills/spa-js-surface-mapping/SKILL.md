---
name: spa-js-surface-mapping
description: "Map JavaScript-heavy / single-page application attack surfaces when curl and classic scanners only see an empty shell: capture browser network traffic, mine JS bundles and source maps for API endpoints, tokens and client-side authorization checks, and convert them into testable web attack channels. Use for modern portals, dashboards and web apps whose real logic is client-side rendered."
tags:
  - spa
  - javascript
  - source-map
  - api-discovery
  - client-side
applies_to:
  technologies:
    - react
    - vue
    - angular
    - nextjs
    - nuxt
    - webpack
    - vite
  vulnerability_families:
    - api-discovery
    - info-disclosure
    - client-side
  asset_types:
    - url
    - service
risk: safe_mode
---

# SPA / JavaScript Surface Mapping

## When to Use

- `curl_http_probe` / `httpx_probe` return a 200 shell page with a single `<div id="app">` or identical body for every path, while the real application is rendered in the browser.
- The target is a modern portal, dashboard, admin console or web app using React/Vue/Angular/Next.js/Nuxt.
- You need the actual API endpoints, authorization checks and data flows that a browser session would execute.

## When NOT to Use

- For static or server-rendered sites, use normal content discovery and request probing instead.
- Do not extract tokens or session data and use them outside the approved scope.
- Do not run the target's JavaScript in a context that can mutate state (no automated clicks on destructive flows such as delete/submit/pay unless the operator explicitly approved that action).

## Workflow

### 1. Prove the shell hypothesis

Record evidence that the page is client-side rendered:

- Root HTML has no meaningful content (single mount node, empty body, identical title).
- Multiple distinct paths return the same shell (compare `content-length` and body hashes with `curl_http_probe`).
- Known static assets (`.js`, `.css`) return different content, proving the app server is alive.

### 2. Load the page in a real browser and capture the network surface

Use `browser_challenge_solve` or a browser-capable tool with network recording enabled:

- Load the approved URL and wait for network idle.
- Capture XHR/fetch requests and WebSocket connections.
- Record response status for each captured endpoint (200 vs 401/403 reveals which endpoints exist behind authentication).
- Note cookies, `Authorization` headers and localStorage/sessionStorage keys the app uses (redact token values in evidence).

This captures the "true API surface" that static scanners miss.

### 3. Mine bundles and source maps

- Download the JS bundles referenced by the shell (URLs under `assets/`, `/static/js/`, `/build/`, `/_next/static/`).
- Look for source map references (`//# sourceMappingURL=...` or `.js.map`); if present, request the map and use it to recover readable module names, route definitions and sometimes original source.
- Extract candidate endpoints from string literals: `/api/...`, `axios.get(`, `fetch(` , `graphql`, `websocket://`/`wss://`, `upload`, `export`, `admin`, `user`, `report`.
- Record the bundle URL, map URL (if exposed) and the extracted endpoint list as artifact evidence.

### 4. Convert findings into testable channels

For each discovered endpoint, create or update candidate findings with:

- `url`, `method`, likely `param`/JSON body shape;
- whether it is reachable without authentication (from step 2 status codes);
- any client-side authorization hints (role checks in JS, hidden admin routes, disabled buttons that the API still accepts).

These channels feed `web_existence_validation` / `web_access_validation` in Stage 2 exactly like Stage 1 candidate findings.

### 5. Record evidence

Evidence must include:

- shell page response (status, body hash);
- browser network capture artifact (redacted);
- bundle/map URLs and extracted endpoint sample;
- status code for each captured endpoint;
- redacted token/session references only (never plaintext secrets).

## Safety Rules

- Only load approved URLs; do not execute attacker-controlled scripts.
- Never click destructive UI flows (submit/delete/pay) without explicit operator approval.
- Redact tokens and session data in all evidence and chat text.
- A client-side route that exists does not mean the API accepts it: treat every extracted endpoint as a candidate until a target-facing request proves it.
