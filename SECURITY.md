# Security Policy (`SECURITY.md`)

**Project:** ACDCR Read-Only Framework Adapters (`acdcr-adapters`)  
**Target Specification:** `acdcr-spec` `v0.1-draft` (`ACDCR-SPEC-07`, `ACDCR-SPEC-09`)

Security vulnerability reporting, coordinated disclosure SLAs (`<= 24h` acknowledgment, `<= 72h` triage, `<= 7d` critical remediation plan, `<= 30d` advisory & regression vector release), and safe-harbor protections follow [`acdcr-spec/SECURITY.md`](https://github.com/0xMrBlueOps/acdcr-spec/blob/main/SECURITY.md).

- **Do NOT open public issues for undisclosed vulnerabilities.**
- Report privately via GitHub Security Advisories: https://github.com/0xMrBlueOps/acdcr-adapters/security/advisories/new
- Adapters and telemetry sidecars are **strictly untrusted and read-only**; any defect that grants enforcement authority, secret access, or control-plane mutation to an adapter is treated as a critical trust-boundary violation.
