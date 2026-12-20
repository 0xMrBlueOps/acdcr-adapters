# Contributing & DCO Policy (`CONTRIBUTING.md`)

All contributions to `acdcr-adapters` are governed by [`acdcr-spec/CONTRIBUTING.md`](https://github.com/0xMrBlueOps/acdcr-spec/blob/main/CONTRIBUTING.md):

1. **DCO 1.1 Sign-Off Required:** Every commit **MUST** carry a `Signed-off-by: Real Name <email>` trailer (`git commit -s`) certifying compliance with the Developer Certificate of Origin 1.1 (`https://developercertificate.org/`) under `Apache-2.0`.
2. **Read-Only Surface Invariant:** Contributions **MUST NOT** add filesystem write access, subprocess execution, secret reads, or enforcement authority to read-only adapters or telemetry sidecars (`ACDCR-SPEC-07`, `ACDCR-SPEC-09`).
3. **Zero Core Changes for New Runtimes:** Onboarding a new runtime adapter **MUST NOT** alter frozen core verifier or enforcement crate semantics.
