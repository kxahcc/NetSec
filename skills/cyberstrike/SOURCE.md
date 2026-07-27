# CyberStrike Skill subset

This directory contains an unmodified, selected subset of Skill packages from CyberStrike.

- Package: `@cyberstrike-io/cyberstrike`
- Version: `1.1.15`
- Upstream: <https://github.com/CyberStrikeus/CyberStrike>
- License: `AGPL-3.0-only`, preserved in `LICENSE`
- Imported content: 27 operational security Skills and 125 OWASP WSTG 4.2 Skills

The NetSec Agent metadata index does not copy Skill bodies into Agent context. Enabled plugin metadata is searched first; a selected `SKILL.md` and its package resources are loaded on demand.

The larger CyberStrike CIS, NIST and MITRE collections are intentionally not vendored as Skills. They are better treated as cited Knowledge and knowledge-graph ingestion sources.
