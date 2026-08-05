---
name: file-upload-validation
description: "Validate file upload endpoints on approved web targets at observation level: discover upload channels, test extension/content-type/magic-byte validation mismatches with benign payloads, locate the stored file path, and record proof without delivering a real webshell or destructive payload. Use when an upload endpoint exists and server-side validation behavior is unknown."
tags:
  - file-upload
  - content-disclosure
  - security-misconfiguration
applies_to:
  vulnerability_families:
    - file-upload
    - content-discovery
    - security-misconfiguration
  asset_types:
    - url
    - service
risk: safe_mode
---

# File Upload Validation

## When to Use

- An upload endpoint is observed (from Stage 1, API discovery, or JS surface mapping) and the target's server-side validation behavior is unknown.
- You need to determine whether the upload endpoint restricts file type, size, content, and where files are stored.

## When NOT to Use

- Do not upload real webshells, malware, or any payload that could execute on the target.
- Do not upload large files or launch denial-of-service tests.
- Do not chain upload with server-side execution unless the operator explicitly approves that escalation in manual_review/open_mode.
- If uploads store files in a public location, never retrieve or open other users' files.

## Workflow

### 1. Map the upload channel

Record:

- upload URL and method (usually multipart `POST`);
- required fields (file field name, CSRF token, session cookie);
- any client-side restrictions (accept attributes, JS size/type checks) that may differ from server-side behavior.

### 2. Establish a baseline with a benign file

Upload a benign text file (e.g. `probe.txt` with a unique marker string) and record:

- response status and body;
- whether a stored URL/path is returned;
- any validation error messages (reveal allowed types/sizes).

### 3. Test validation mismatches with non-executable probes

For each probe, change exactly one dimension and keep the payload non-executable:

- Extension vs content: `probe.txt` with PNG magic bytes; `probe.png` containing text; uppercase/double extensions (`probe.PNG`, `probe.txt.png`).
- Content-Type header vs actual bytes: `image/png` Content-Type with text body.
- Trailing bytes / null-byte variants only when the framework is known to mishandle them and the operator approved edge-case testing.

Record accept/reject for each combination. A combination accepted by the server that the client-side check would reject is a candidate `file_upload` finding (client-side validation bypass), not yet a webshell.

### 4. Locate the stored file

If the response returns a path/URL, request it once:

- verify the file is publicly reachable;
- record the storage path pattern (e.g. `/uploads/2026/08/<random>.txt`);
- a predictable path pattern combined with the extension bypass is a stronger candidate for stored-content exploitation, but do not upload executable content to prove it.

### 5. Record evidence

Findings include:

- upload URL, fields, baseline response;
- probe matrix (extension/content-type/bytes → accepted/rejected) with exact requests;
- stored path/URL and reachability;
- classification: client-side validation bypass, content-type confusion, path disclosure, or no observable flaw.

## Safety Rules

- Benign, non-executable payloads only; no webshells or malware.
- No size abuse or DoS.
- Never read or download other users' uploaded files.
- Server-side execution (RCE) requires an explicit operator gate and must never be attempted with a real webshell before approval.
