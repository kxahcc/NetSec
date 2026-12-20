# Web Intelligence Service

`netsec_web_intel_service` is the Runtime V3 domain-intelligence parsing and
normalization service. It owns canonical domain/URL/host/ASN parsing plus the
Recon, Web/API and OSINT capability-result normalizers.

It contains no model loop, workflow, target exploration policy, approval logic,
Judge authority or FastAPI/control-plane store dependency. Control-plane code
consumes its pure typed output to build project read models and business views.

Canonical repository rules: [docs/design/repository-architecture.md](../../docs/design/repository-architecture.md).
