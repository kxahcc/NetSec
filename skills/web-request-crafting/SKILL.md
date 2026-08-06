---
name: web-request-crafting
description: "Craft precise HTTP(S) test requests for approved web targets: raw curl/httpie/Python requests, session and CSRF management, cookie jars, payload encoding, request-pair diffs, response inspection, and Burp/browser-assisted replay when interactive analysis is needed. Use when generic scanners are noisy, an API needs exact JSON/headers, or a channel requires controlled one-variable-at-a-time probing."
tags:
  - web
  - http
  - request-crafting
  - scripting
  - burp
  - proxy
applies_to:
  vulnerability_families:
    - web
    - api
    - request-crafting
    - content-discovery
  asset_types:
    - url
    - service
risk: safe_mode
---

# Web Request Crafting and Response Analysis

## When to Use

- Generic scanners are too noisy or miss the channel (custom JSON APIs, authenticated flows, blind parameters, multi-step forms).
- You need exact control over headers, cookies, CSRF tokens, body shapes, encoding, or timing.
- You must compare two requests that differ in exactly one variable to prove or refute a channel.
- A stage requires writing a small local helper script (Python `requests`/`http.client`, or curl loops) to probe many parameter values or parse responses.

## When NOT to Use

- For standard content discovery, prefer `ffuf_content_discovery` / `nuclei_safe_templates` first.
- Do not use hand-crafted requests for credential stuffing, password spraying, or OTP guessing.
- Do not craft requests outside the approved target scope or against third-party hosts discovered in responses.

## Workflow

### 1. Capture a faithful baseline

Record the exact request the application makes:

- Method, URL, query, headers (including `Cookie`, `Authorization`, `X-CSRF-Token`), and body (JSON/multipart/form).
- The full response: status, headers, body size, body markers (title, error strings, data fields), and timing.
- Save both request and response under `artifacts/runs/<run_id>/` as artifact refs.

Sources: `curl_http_probe` with `include_headers: true`, browser network capture (see `spa-js-surface-mapping`), or Burp history when connected (`burp_findings`/HTTP exchange views).

### 2. Manage sessions, cookies and CSRF

- Use a cookie jar file (`curl -b/-c`) or Python `requests.Session` for multi-step flows.
- Extract CSRF tokens with a regex or JSONPath on the page/API response; verify the token is consumed once per request.
- Replay cookies from `browser_challenge_solve` or an operator-provided session cookie when a login wall or challenge gates the channel.
- Never persist plaintext secrets; store redacted references.

### 3. Run request pairs (one variable at a time)

For every hypothesis:

- Baseline request (B) vs modified request (M) where only the tested variable changes (param value, header, method, body field, cookie scope).
- Record `status_B vs status_M`, `body_length_B vs body_length_M`, and a field-level diff (use Python `difflib` or `json.tool` for JSON).
- A meaningful delta is evidence; an identical response is negative evidence for that variable.

Examples:

- IDOR: object A vs object B with the same session.
- AuthZ: unauthenticated vs authenticated to the same endpoint.
- Injection: baseline input vs payload with an observable echo/delay/error.
- Content discovery: existing path vs nonexistent path to calibrate 404 handling.

### 4. Write and run local helper scripts

When a loop or parser is needed, write a small Python script and run it through the approved execution path:

```python
import json, requests

session = requests.Session()
session.headers.update({"User-Agent": "netsec-agent", "Cookie": "<redacted jar or token>"})
baseline = session.get("https://target/api/items/1", timeout=10)
modified = session.get("https://target/api/items/2", timeout=10)
print(json.dumps({
    "baseline": {"status": baseline.status_code, "length": len(baseline.text)},
    "modified": {"status": modified.status_code, "length": len(modified.text)},
    "delta": modified.status_code != baseline.status_code or len(modified.text) != len(baseline.text),
}, ensure_ascii=False))
```

- Keep scripts under `artifacts/runs/<run_id>/scripts/` so they become auditable artifacts.
- Print compact JSON for the model to parse; avoid dumping full bodies.
- Timeout every request; add retry only for transient transport errors, never to brute force.

### 5. Inspect and diff responses

- Prefer structured fields: `jsonpath` on JSON bodies, `content-type`, `set-cookie`, `location`, error codes.
- Use `resource_read` with `grep`/`jsonpath` on saved artifacts instead of re-fetching.
- Compare against the baseline, not against intuition: a "suspicious" header alone is not a finding.

### 6. Interactive replay through Burp/browser when needed

- If the application requires interactive analysis (broken auth flows, client-side state, WebSocket), use `burp_active_scan`/`burp_scan_status`/`burp_findings` when a Burp instance is connected, or browser network capture for client-side flows.
- Use the browser to observe what the app actually sends (headers, cookies, timing), then replay the same request shape with curl/Python for controlled probing.

### 7. Record verdicts

For each channel, emit a `channel_verdicts` entry:

- `confirmed` with the exact request pair and response delta;
- `refuted` with the explicit negative result;
- `unresolved` with the repair action (change tool/params/session/method) instead of a finding.

## Safety Rules

- Approved scope only; never follow discovered third-party hosts.
- One variable per request pair; no stuffing, spraying, or OTP guessing.
- Scripts are local analysis helpers: they only issue bounded HTTP(S) requests to the approved target and never mutate data or upload payloads without an operator gate.
- Redact cookies, tokens and secrets in all artifacts, events and chat text.
