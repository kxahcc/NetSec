# Web Asset Intelligence Agent

This service will implement the V2 front-stage agent:

```text
Domain / CIDR / ASN
  -> passive discovery
  -> normalization and deduplication
  -> ownership and boundary analysis
  -> user scope/asset/quota confirmation
  -> active Web probing
  -> safe validation
  -> AssetAssessmentPackage
```

Hard boundary: this agent does not execute RCE, destructive tests, host control, persistence, credential exfiltration, or L4/L5 impact actions. It produces asset intelligence, Web attack surface, technology evidence, and safe vulnerability candidates for later Host Pentest handoff.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_web_intel_agent.normalization` | Candidate asset normalization, stable asset IDs, source merge, deduplication |
| `netsec_web_intel_agent.boundary` | Manual-confirmation checks for CDN/WAF/shared IP/wildcard DNS/cross-domain redirect/low ownership confidence |
| `netsec_web_intel_agent.assessment` | Builds `AssetAssessmentPackage` from approved assets, Web surface, evidence, findings, and recommended paths |
| Passive discovery | Planned |
| Active probing | Planned and approval-gated |

Worker roles planned:

| Worker | Responsibility |
| --- | --- |
| Passive Recon | CT logs, subdomain tools, WHOIS/ASN, passive DNS, search sources |
| DNS/Ownership | Resolution snapshots, CDN/WAF/cloud/shared-IP/third-party SaaS analysis |
| Web Surface | HTTP liveness, redirects, screenshots, crawling, headers, TLS, technologies |
| Technology/WAF | Stack fingerprinting, framework inference, WAF/CDN behavior |
| Safe Validation | Nuclei safe templates, exposed files, weak configuration, management surfaces |
