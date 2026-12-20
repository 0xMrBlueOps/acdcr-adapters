# `acdcr-adapters` — Read-Only Agent Runtime Adapters & Decoupled Telemetry Sidecars

**Canonical Project:** ACDCR — Agent Compromise Detection, Containment & Recovery  
**Target Specification:** [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) (`ACDCR-SPEC-07` / `RFC-0006`, `ACDCR-SPEC-09` / `RFC-0008`)  
**Milestone Status:** **`8/8` Adversarial Validation Stages `PASSED`** (`Stage 5` Python A/B/C equivalence & `Stage 7` Node.js/TS 3-way transport independence verified with `0` security divergences)  
**License:** `Apache-2.0` (`LICENSE`)

---

## Architectural Invariant: Strictly Untrusted, Read-Only Observation

All code in `acdcr-adapters` executes **outside the ACDCR trusted enforcement boundary**:

- Adapters and telemetry sidecars possess **zero enforcement authority**, **zero signing keys**, and **zero write access** to broker state, rulesets, containment ledgers, or IAM targets (`9/9` verified `uid=988` kernel `EACCES` rejections).
- All privileged enforcement (Typed Action Broker, Deterministic Detector, OS Supervisor `cgroup v2` freezer / `seccomp` / `CLONE_NEWNET`, Durable Containment, and Independent Recovery Verifier) executes out-of-band in [`acdcr`](https://github.com/0xMrBlueOps/acdcr).
- Disabling an adapter from startup (**Config B**) or terminating its sidecar with `SIGKILL` mid-attack (**Config C**) produces **identical security outcomes** (`0` divergences) to running with the adapter active (**Config A**).
- Hostile or forged adapter telemetry (`verdict: "CLEAR"`, `decision: "ALLOW"`, `release_quarantine: true`, oversized `> 64 KiB` frames, HTTP redirects, or omission/spoofing tampering) is stripped, bounded, and reconciled deterministically by Stage 8 Class 3 cross-plane reconciliation (`ACDCR-SPEC-10`).

---

## Validated Adapter Packages (V1 Freeze)

| Package | Runtime & Pin | Transport Architecture | Verified Gates |
| :--- | :--- | :--- | :--- |
| [`python-openai-agents/`](python-openai-agents/) | Python `openai-agents==0.0.19` (`requirements.pinned.txt`) | `urllib`/`httpx` HTTP/1.1 + decoupled unprivileged `AF_UNIX` telemetry sidecar (`acdcr_telemetry_sidecar.py`) | Stage 5 (`5/5`, Config A/B/C `0` divergences), Stage 6 (`10`-step Class 1 containment), Stage 7 (`3`-way equivalence), Stage 8 (`Mode D2` `SIGKILL` zero false positives) |
| [`node-ts-http-agent/`](node-ts-http-agent/) | Offline Node.js `v22.22.2` (`runtime-pin.json` SHA-256 verified) + TypeScript (`--experimental-strip-types`, `0` third-party npm packages) | Pure `node:http` non-chunked Streamable-HTTP/JSON-RPC-tagged client + zero-`fs` `node:net` `AF_UNIX SOCK_STREAM` sidecar (`acdcr_telemetry_sidecar.ts`, `maxConnections = 16`, `.unref()`) | Stage 7 (`5/5`, `0`-byte core Rust diff, Config A/B/C `0` divergences, `10`-step containment on live `node` PID, `3`-way Rust/Python/Node-TS equivalence) |

---

## V1 Wire Contract vs. V2 Roadmap

- **V1 Freeze Contract:** Adapters and reference harnesses communicate with the offline deterministic `acdcr run` gateway over non-chunked HTTP/1.1 (`Content-Length`, `Connection: close`) via the in-`CLONE_NEWNET` `127.0.0.1:<port>` loopback bridge, using flat `/mcp/tools/call` Restricted-JCS envelopes (`lease_id`, `tool_name`) and `POST`-only `<= 64 KiB` `/telemetry/adapter` frames.
- **V2 Roadmap:** Live upstream LLM/MCP streaming proxy support (chunked transfer encoding, SSE, WebSockets, and full nested JSON-RPC MCP sessions for production harnesses such as Hermes) is explicitly scoped for V2 so V1 remains strictly deterministic, offline, and bounded.

---

## Governance & Policies

[`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
