# Adapter Governance (`GOVERNANCE.md`)

**Project:** ACDCR Read-Only Framework Adapters (`acdcr-adapters`)

1. **Subordination to `acdcr-spec`:** All runtime adapters and decoupled telemetry sidecars are subordinate to [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) (`ACDCR-SPEC-07` and `ACDCR-SPEC-09`).
2. **Untrusted Read-Only Boundary Invariant:** Adapters and sidecars **MUST** remain separately packaged, unprivileged, read-only observers outside the ACDCR trusted enforcement boundary. Disabling or `SIGKILL`ing an adapter/sidecar mid-attack **MUST** yield identical broker decisions, OS containment transitions, and dual offline verifier outcomes.
3. **Version Pinning & Offline Determinism:** Reference adapter harnesses **MUST** pin runtime/dependency versions and operate offline inside `CLONE_NEWNET` without runtime package downloads.
