---
name: captcha-challenge-handling
description: "Identify and handle CAPTCHA, 2FA/OTP, step-up verification and other human-verification walls at observation level: classify the verification type, try legitimate non-interactive bypasses and session/cookie reuse first, use browser challenge solving only for low-volume behavioral challenges, and route interactive OTP/2FA to an operator gate. Never brute-force verification codes or bypass 2FA at scale."
tags:
  - captcha
  - 2fa
  - otp
  - verification
  - authentication
  - anti-automation
applies_to:
  vulnerability_families:
    - auth
    - access-control
    - anti-automation
  asset_types:
    - url
    - service
risk: safe_mode
---

# CAPTCHA / Verification Wall Handling

## When to Use

- The target returns a CAPTCHA (image, slider, checkbox, reCAPTCHA/hCaptcha/Geetest), an OTP/2FA step, phone/email verification, or another human-verification wall.
- Automated probes keep getting challenged after N requests while a normal browser session works.
- You need to reach an authenticated or verified surface and the only blocker is a verification step.

## When NOT to Use

- For anti-bot JavaScript challenges (River Security/瑞数, Cloudflare `cf-chl`, Akamai `_abck`, AWS WAF) use `waf-challenge-bypass` instead; this skill covers interactive human-verification walls.
- Never brute-force OTPs/2FA codes, never race the verification endpoint, never rotate IPs to evade rate limits, and never solve CAPTCHAs at scale.
- If the verification wall protects an access boundary that the operator did not authorize, stop.
- Do not automate third-party CAPTCHA-solving services unless the operator explicitly approved that connector.

## Workflow

### 1. Classify the verification wall

Record the exact type and evidence:

- **CAPTCHA**: image/slider/checkbox served by reCAPTCHA, hCaptcha, Geetest, or a custom challenge; note the visible form fields and endpoint.
- **2FA/OTP**: TOTP app, SMS/email code, backup codes, or step-up verification after login; note which factor is requested.
- **Behavioral challenge**: mouse-movement/JS proof that is technically a challenge but not a WAF signature (often paired with a CAPTCHA fallback).

Evidence: HTTP status, response body markers (e.g. `g-recaptcha`, `h-captcha`, `geetest`, `totp`, `verificationCode`), and the exact URL/endpoint that gates the next step.

### 2. Try legitimate non-interactive routes first

Before touching the challenge itself, test whether the verification is actually enforced on every path:

- Call the underlying API directly (`curl_http_probe`) instead of the web page; many implementations protect the page but leave API endpoints unverified.
- Check whether a session/remember-me cookie from an earlier authenticated response can be replayed to the protected endpoint.
- Check static/test/QA endpoints (e.g. `/health`, `/api/v1/ping`, Swagger, actuator) for whether they skip verification.
- Look for a documented test-OTP / sandbox mode only when it is publicly documented for the product; never guess codes.

Record every attempted route with its result (200 real content, 401, challenge again). These observations are candidate findings even if the wall still holds.

### 3. Solve low-volume behavioral challenges with a real browser

For a challenge that a real browser can clear without human input (slider automation risks excluded), follow the `waf-challenge-bypass` browser flow:

- Call `browser_challenge_solve` with `max_wait_seconds`, a run-local `cookie_jar_path`, and an optional screenshot.
- If `solved` is true, replay the returned cookies into `curl_http_probe` / `httpx_probe` and re-test the gated path.
- Do not loop the same solve more than twice; a challenge that repeatedly fails is a coverage result, not a finding.

### 4. Route interactive 2FA/OTP to the operator gate

If the wall requires a real human factor (SMS/email code, authenticator app, phone verification):

- Do not guess, brute-force, or race codes.
- Create an explicit operator request through the normal interaction/gate channel: ask for a one-time code or an existing session cookie.
- If the operator provides a code, use it once for the authorized login flow and record only the outcome, never the code itself.
- If no code is available, record the surface as `blocked` with the verification type and the exact next-step request; do not mark it as a vulnerability.

### 5. Record evidence and coverage

- For successful verification: cookie/session proof, the now-reachable surface, and the exact step that cleared.
- For unresolved walls: `waf_blocked`-style coverage with challenge type, endpoint, markers, and a repair note ("operator-provided OTP/session required" or "browser solve + cookie replay attempted").
- A verification wall is a coverage result, not a vulnerability. Only report it as a security finding if it is misconfigured in a measurable way (e.g. the API bypass in step 2 exposes sensitive data without verification).

## Safety Rules

- No OTP/2FA brute force, racing, or rate-limit evasion.
- No third-party CAPTCHA-solving automation without explicit operator approval of that connector.
- Keep challenge cookies and screenshots under `artifacts/runs/<run_id>/`; never persist OTP codes or plaintext secrets.
- If the wall cannot be cleared, stop after two solve attempts and request operator input instead of improvising bypasses.
