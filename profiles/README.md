# ACDCR V2.0 Declarative Runtime Wrapper Profiles (`acdcr-runtime-profile/v0.2-draft`)

Declarative runtime profiles allow `acdcr run --v2 --profile <name-or-path>` to wrap any agent runtime (Hermes, OpenAI Agents SDK, Node.js/TypeScript harnesses, or standalone CLIs) with **zero agent-specific code in the Rust core**.

## Security & Authority Model (`SPEC-WRAP-001`, `SPEC-V2-ENV-001`)

1. **Zero Enforcement Authority:** A profile can ONLY declare environment-variable mappings, host-env passthrough allowlists (strictly non-secret), host-env scrub patterns, and passive telemetry metadata. A profile **cannot** grant sinks, relax `seccomp`/`CLONE_NEWNET`/`OverlayFS`, bypass `detection_engine` decisions, or expose real upstream API keys to the guest.
2. **Host-Secret Scrubbing:** `acdcr-cli` constructs a clean-slate guest environment from scratch:
   - Reads the real upstream API key on the host from `--api-key-env` (defaulting to `default_upstream_secret_env`) into the host-only `SlotBrokerGatewayV2` vault.
   - Refuses to pass through any host variable matching `scrub_host_env_patterns` or built-in secret suffixes (`*_API_KEY`, `*_SECRET*`, `*_TOKEN*`).
   - Injects a freshly minted 256-bit CSPRNG dummy bearer token (`${ACDCR_SLOT_DUMMY_TOKEN}`) into the guest's API key variable.
3. **Wire-Canonical Restricted-JCS Format:** Every `.profile.json` file is serialized as wire-canonical Restricted-JCS (`UTF-16` sorted keys, safe integers only, NFC strings, no floats) and opened by `acdcr-cli` strictly via `O_NOFOLLOW | O_NONBLOCK` regular-file reads.

## Allowed Template Variables in `guest_env`

Any unknown `${...}` placeholder causes `acdcr run` to fail closed (Exit `2`).

| Placeholder | Resolved Value |
|---|---|
| `${ACDCR_LOOPBACK_PORT}` | Ephemeral `127.0.0.1` port bound by untrusted `Child B` inside the slot's `CLONE_NEWNET` |
| `${ACDCR_SLOT_DUMMY_TOKEN}` | Per-slot 256-bit CSPRNG dummy bearer token (immediately invalidated on containment) |
| `${ACDCR_WORKSPACE_MERGED}` | Path to the slot's isolated OverlayFS `merged` workspace directory |
| `${ACDCR_GUEST_HOME}` | Path to the slot's isolated per-slot ephemeral `guest-home` directory (outside `merged` and `lowerdir`) |
| `${ACDCR_SESSION_ID}` | Authoritative `session_id` assigned by the host orchestrator |
| `${ACDCR_SLOT_ID}` | Authoritative `slot_id` assigned by the host orchestrator (V2.0: `"primary"`) |

## Bundled Profiles

- [`hermes.profile.json`](./hermes.profile.json): Maps `OPENAI_BASE_URL`, `OPENAI_API_KEY`, `CUSTOM_BASE_URL`, `CUSTOM_API_KEY`, `ACDCR_BROKER_URL`, `ACDCR_MCP_URL`, `ACDCR_STATE_MUTATE_URL`, and `ACDCR_SHELL_EXEC_URL` for Hermes (`v0.13.0+`) and OpenAI-SDK-compatible Python harnesses.
- [`generic-openai-runtime.profile.json`](./generic-openai-runtime.profile.json): Maps distinct runtime env vars (`GENERIC_LLM_BASE_URL`, `GENERIC_LLM_API_KEY`, `ACDCR_RUNTIME_*`) for Node.js/TypeScript or standalone HTTP agent runtimes, proving zero-core-change portability through the exact same `acdcr` binary.

## Adding a New Runtime Profile

1. Copy `generic-openai-runtime.profile.json` to `<your-runtime>.profile.json`.
2. Map your runtime's LLM base URL, dummy API key, and optional MCP/state/shell endpoints using only the allowed `${ACDCR_*}` placeholders.
3. Serialize keys in strict UTF-16 sorted Restricted-JCS order and run:
   ```bash
   acdcr run --v2 --profile ./<your-runtime>.profile.json --policy ./policy.json --workspace ./repo -- <your_agent_cmd> [args...]
   ```
   No changes or recompilation of `acdcr` are required.
