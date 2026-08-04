---
source_id: cwe.top25.2023
title: CWE Top 25 Most Dangerous Software Weaknesses (2023)
source_type: builtin
status: active
trust_level: builtin_reviewed
version: "1.0"
summary: The 25 most dangerous software weaknesses with detection and verification pointers for black-box Web testing.
tags: [cwe, top25, weakness, testing]
applies_to:
  vulnerability_families: [memory-safety, injection, auth, access-control, crypto, xss, ssrf, path-traversal, deserialization, log-injection]
  stages: [safe_validation, validation, vulnerability_hypothesis]
---

# CWE Top 25 (2023) Black-Box Testing Reference

This reference maps the most dangerous weakness classes to observation-level
Web testing actions. All actions remain non-destructive and in scope.

## Memory-safety cluster (mostly source-level, low black-box yield)

- CWE-787 Out-of-bounds Write, CWE-416 Use After Free, CWE-79 XSS, CWE-89 SQL Injection, CWE-352 CSRF, CWE-434 Unrestricted Upload, CWE-502 Deserialization of Untrusted Data, CWE-190 Integer Overflow, CWE-22 Path Traversal, CWE-77 Command Injection.
- Black-box note: memory-safety issues are usually confirmed via crash/error behavior or known vulnerable component versions, not by payloads. Prefer fingerprint-to-CVE mapping.

## Directly testable in black-box Web testing

- **CWE-79 XSS**: reflected/stored/DOM contexts; verify with `browser_verify` (client-side marker execution) when available.
- **CWE-89 SQLi**: parameter behavior with boolean/error/time markers; `sqlmap_safe_probe` only in safe profile and with operator approval.
- **CWE-352 CSRF**: state-changing requests without anti-CSRF token; check SameSite and Origin validation.
- **CWE-434 Unrestricted Upload**: extension/content-type filters, upload path, webshell behavior (only in lab/approved validation).
- **CWE-502 Deserialization**: Java/PHP/Python deserialization markers in base64 payloads; validate only with known-safe signatures.
- **CWE-22 Path Traversal**: encoded traversal in file parameters; observe error/content differences.
- **CWE-77 Command Injection**: OS-command parameters; verify with marker commands only under approved validation.
- **CWE-918 SSRF**: URL/fetch parameters (see `attack-ssrf`).
- **CWE-306/287/862/863 auth & authorization**: unauthenticated endpoint probing, privilege escalation, BOLA/BFLA.
- **CWE-611 XXE**: XML upload/import endpoints (see `attack-xxe`).
- **CWE-532 Log Injection**: CRLF in log-relevant inputs.
- **CWE-79/116/117 Web/Log injection cluster**: header and log injection observation.

## Crypto / secrets cluster

- CWE-327 Broken Crypto, CWE-798 Hardcoded Credentials: inspect TLS parameters, JWT algorithms, source/config exposure, default credentials in management interfaces.

## Verification rules

- A weakness becomes a finding only with a concrete request/response pair and impact; do not report generic "headers missing" as CWE findings.
- When a version fingerprint matches a CWE-linked known vulnerability, use the CVE connector to enrich the finding instead of re-testing by brute force.
