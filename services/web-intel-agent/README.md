# Web Asset Intelligence Agent

This service will implement the V2 front-stage agent:

```text
Domain / CIDR / ASN
  -> passive discovery
  -> normalization and deduplication
  -> ownership and boundary analysis
  -> user scope/asset/quota confirmation
  -> active Web probing
  -> Web/API/admin/login/cloud exposure surface
  -> safe validation
  -> AssetAssessmentPackage
```

Boundary: this agent owns Stage 1 asset intelligence and Web/API attack-surface work, so it does not execute Host control, RCE, Command Primitive, or L4/L5 actions itself. It produces asset intelligence, Web/API surface, technology evidence, and safe vulnerability candidates for later Host Pentest handoff. Web/domain handoff uses Web assessment coverage; explicit approved IP/service targets may enter direct Host review without forced Web assessment.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_web_intel_agent.normalization` | Candidate asset normalization, stable asset IDs, source merge, deduplication |
| `netsec_web_intel_agent.boundary` | Manual-confirmation checks for CDN/WAF/shared IP/wildcard DNS/cross-domain redirect/low ownership confidence |
| `netsec_web_intel_agent.assessment` | Builds `AssetAssessmentPackage` from approved assets, Web surface, evidence, findings, and recommended paths |
| `netsec_web_intel_agent.web_surface` | Approved-only Web probing plan/execution, Nuclei safe template policy, optional katana/naabu/Nmap planning and parser layer, stdout/stderr evidence artifact persistence, URL/path/API/admin/login/exposure surface classification, Web service observations, and `hosts_service` relation generation |
| Passive discovery | Started with scope seed/subfinder/amass dry-run planning and parser layer |
| Active probing | Started and approval-gated |

Worker roles planned:

| Worker | Responsibility |
| --- | --- |
| Passive Recon | CT logs, subdomain tools, WHOIS/ASN, passive DNS, search sources |
| DNS/Ownership | Resolution snapshots, CDN/WAF/cloud/shared-IP/third-party SaaS analysis |
| Web Surface | HTTP liveness, redirects, screenshots, crawling, paths, API endpoints, login/admin interfaces, headers, TLS, technologies |
| Technology/WAF | Stack fingerprinting, framework inference, WAF/CDN behavior |
| Safe Validation | Nuclei safe templates, exposed files, weak configuration, management surfaces |
