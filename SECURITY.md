# Security Policy (`SECURITY.md`)

**Project:** ACDCR Read-Only Framework Adapters (`acdcr-adapters`)  
**Target Specification:** `acdcr-spec` `v0.1-draft` (`ACDCR-SPEC-07`, `ACDCR-SPEC-09`)

Security vulnerability reporting, coordinated disclosure SLAs (`<= 24h` acknowledgment, `<= 72h` triage, `<= 7d` critical remediation plan, `<= 30d` advisory & regression vector release), and safe-harbor protections follow [`../acdcr-spec/SECURITY.md`](../acdcr-spec/SECURITY.md).

- **Do NOT open public issues for undisclosed vulnerabilities.**
- Report privately via GitHub Security Advisories or PGP-encrypted email to `security@acdcr.dev`.
- Adapters and telemetry sidecars are **strictly untrusted and read-only**; any defect that grants enforcement authority, secret access, or control-plane mutation to an adapter is treated as a critical trust-boundary violation.
