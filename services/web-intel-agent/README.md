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

Hard boundary: this agent does not execute RCE, destructive tests, host control, persistence, credential exfiltration, or L4/L5 impact actions. It produces asset intelligence, Web/API attack surface, technology evidence, and safe vulnerability candidates for later Host Pentest handoff. Stage 2 handoff in the control plane requires approved targets to be covered by a Web surface assessment.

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
