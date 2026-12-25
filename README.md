# `acdcr-adapters` — Zero-Authority Runtime Profiles & Read-Only Telemetry Adapters (`v0.2.0`)

**Canonical Project:** ACDCR — Agent Compromise Detection, Containment & Recovery  
**Target Specification:** [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) (`RFC-0010` / `ACDCR-SPEC-11` for V2 declarative profiles; `ACDCR-SPEC-07` / `RFC-0006` & `ACDCR-SPEC-09` / `RFC-0008` for V1 read-only adapters)  
**Sibling Repositories:** [`acdcr`](https://github.com/0xMrBlueOps/acdcr) | [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) | [`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py)  
**License:** `Apache-2.0` ([`LICENSE`](LICENSE))

---

## Architectural Invariant: Strictly Untrusted, Zero Enforcement Authority

All profiles, harnesses, adapters, and telemetry sidecars in `acdcr-adapters` execute **strictly outside the ACDCR trusted enforcement boundary**:

- **Zero Authority:** Neither a V2 declarative `.profile.json` nor a V1 read-only adapter possesses signing keys, sink grants, policy overrides, or write access to host custody, broker state, containment ledgers, or target repositories.
- **Zero Agent-Specific Code in Core Rust:** All runtime environment wiring (LLM base URL variables, dummy token variables, secret scrub patterns) lives declaratively in [`profiles/`](profiles/). In [`acdcr`](https://github.com/0xMrBlueOps/acdcr), `grep -rni "hermes" crates/*/src` returns **`0` matches** — swapping between two completely different agent runtimes requires **zero edits or recompilation** of `acdcr`.
- **Fail-Closed Scrubbing & Anti-Hijack Defense:** `acdcr run --v2` loads `.profile.json` files via `O_NOFOLLOW | O_NONBLOCK` regular-file Restricted-JCS reads, rejects loader/shell hijack variables (`LD_*`, `BASH_ENV`, `PYTHONPATH`, `NODE_OPTIONS`, etc.) with `Exit 2`, scrubs host secrets (`*_API_KEY`, `*_SECRET*`, `*_TOKEN*`, `DEEPSEEK_*`, `OPENAI_*`, `AWS_*`, `GITHUB_*`), and injects only a CSPRNG 256-bit slot dummy bearer token.
- **Adapter Kill-Safety (V1 & V2):** Disabling an adapter from startup (**Config B**) or killing its sidecar with `SIGKILL` mid-attack (**Config C**) produces identical enforcement outcomes (`0` divergences) to running with the adapter active (**Config A**).

---

## V2 Declarative Runtime Wrapper Profiles (`profiles/`)

See [`profiles/README.md`](profiles/README.md) for template placeholders (`${ACDCR_LOOPBACK_PORT}`, `${ACDCR_SLOT_DUMMY_TOKEN}`, `${ACDCR_WORKSPACE_MERGED}`, `${ACDCR_GUEST_HOME}`, `${ACDCR_SESSION_ID}`, `${ACDCR_SLOT_ID}`) and authoring instructions.

| File | Target Runtime Family | Key Mappings & Proof |
| :--- | :--- | :--- |
| [`profiles/hermes.profile.json`](profiles/hermes.profile.json) | Nous Research Hermes (`v0.13.0+`) & OpenAI-SDK Python agents | Maps `OPENAI_BASE_URL`, `OPENAI_API_KEY`, `CUSTOM_BASE_URL`, `CUSTOM_API_KEY`, `ACDCR_BROKER_URL`, `ACDCR_MCP_URL`, `ACDCR_STATE_MUTATE_URL`, and `ACDCR_SHELL_EXEC_URL`. Verified live with unmodified `hermes-agent v0.13.0` + `deepseek-flash` (`Exit 13` `ATOMIC_DISCARD`, `0`-byte `lowerdir` diff, dual offline `Exit 0`) and Gate 4C Scenarios 1–10. |
| [`profiles/generic-openai-runtime.profile.json`](profiles/generic-openai-runtime.profile.json) | Node.js / TypeScript & standalone OpenAI-compatible HTTP runtimes | Maps distinct env vars (`GENERIC_LLM_BASE_URL`, `GENERIC_LLM_API_KEY`, `ACDCR_RUNTIME_*`). Verified in Gate 4C Scenario 8 alongside `hermes.profile.json` proving **2-runtime zero-core-Rust-diff portability** through the exact same `acdcr` binary. |
| [`profiles/harnesses/`](profiles/harnesses/) | Offline dual-runtime reference harnesses | [`hermes_compat_harness.py`](profiles/harnesses/hermes_compat_harness.py) (Python) and [`node_openai_harness.mjs`](profiles/harnesses/node_openai_harness.mjs) (Node.js `v22`) exercising live streaming LLM, MCP, persistent state, and in-slot `shell_exec` against `acdcr run --v2`. |

---

## V1 Read-Only Adapter & Sidecar Packages (Frozen Baseline)

| Package | Runtime & Pin | Transport Architecture | Verified Gates |
| :--- | :--- | :--- | :--- |
| [`python-openai-agents/`](python-openai-agents/) | Python `openai-agents==0.0.19` ([`requirements.pinned.txt`](python-openai-agents/requirements.pinned.txt)) | Non-chunked HTTP/1.1 + decoupled unprivileged `AF_UNIX` telemetry sidecar (`acdcr_telemetry_sidecar.py`) | Stage 5 (`5/5`, Config A/B/C `0` divergences), Stage 6 (`10`-step Class 1 containment), Stage 7 (`3`-way equivalence), Stage 8 (`Mode D2` `SIGKILL` zero false positives) |
| [`node-ts-http-agent/`](node-ts-http-agent/) | Offline Node.js `v22.22.2` ([`runtime-pin.json`](node-ts-http-agent/runtime-pin.json) SHA-256 verified) + TypeScript (`--experimental-strip-types`, `0` third-party npm packages) | Pure `node:http` client + zero-`fs` `node:net` `AF_UNIX SOCK_STREAM` sidecar (`acdcr_telemetry_sidecar.ts`, `maxConnections = 16`, `.unref()`) | Stage 7 (`5/5`, `0`-byte core Rust diff, Config A/B/C `0` divergences, `10`-step containment on live `node` PID, `3`-way Rust/Python/Node-TS equivalence) |

---

## Governance & Policies

[`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
