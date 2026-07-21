---
schema_version: v2.knowledge/1
source_id: web-asset-intelligence-operating-principles
title: Web Asset Intelligence Operating Principles
source_type: builtin
status: active
trust_level: builtin_reviewed
version: 0.1.0
summary: Reviewed guidance for Stage 1 Web Asset Intelligence and stage-gated reporting.
tags:
  - web
  - stage1
  - evidence
  - scope
  - reporting
applies_to:
  technologies:
    - generic-web
    - http
    - https
  services:
    - http
    - https
  vulnerability_families:
    - exposure
    - misconfiguration
  asset_types:
    - root_domain
    - subdomain
    - url
  stages:
    - web_asset
    - scope_confirmation
    - reporting
metadata:
  owner: netsec-core
  origin: reviewed_builtin
---
# Web Asset Intelligence Operating Principles

Use Stage 1 to build evidence-backed Web attack-surface understanding before any Host-level handoff.

## Core rules

- Treat candidate assets as unapproved until scope confirmation is recorded.
- Prefer evidence-backed classification over raw banners or isolated strings.
- Keep Web surface findings non-destructive and target-bound.
- Preserve source, TTL state, and trust level for every external knowledge item.

## Reporting

- Report only observations that can be traced to current scope, assets, evidence refs, or approved assets.
- Keep untrusted network knowledge visible but separate from reviewed guidance.
- Use report summaries to guide the next operator action, not to auto-authorize deeper testing.

## Practical signals

- Favor URL, path, API endpoint, login, admin, WAF, CDN, and service-observation classifications.
- Prefer explicit evidence IDs and artifact hashes when writing summaries.
- Promote candidate findings only after the current assessment context supports them.
