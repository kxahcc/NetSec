---
schema_version: v2.skill/1
name: web-safe-recon
version: 0.1.0
status: approved
title: Web Safe Recon
summary: Safe Web asset discovery pattern for authorized root-domain engagements.
applies_to:
  technologies:
    - generic-web
  services:
    - http
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - root_domain
    - subdomain
    - url
  risk_modes:
    - safe_recon
risk: safe_recon
evidence_requirements:
  - Source URL, command output, or operator-approved scope seed must be retained before promoting a finding.
  - Banner or title text alone is only a weak signal and cannot prove exploitability.
tags:
  - web
  - passive-discovery
  - safe-recon
review:
  sanitized: true
  reviewed_by: netsec-core
---
# Web Safe Recon

Use this skill when the engagement starts from a root domain and the current task is still in Stage 1 Web Asset
Intelligence.

Focus on passive discovery, source tracking, normalization, ownership confidence, and human approval before any active
probe. Treat every discovered host as a candidate until Scope confirmation is recorded.

