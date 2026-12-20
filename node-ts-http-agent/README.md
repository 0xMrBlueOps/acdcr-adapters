# ACDCR Runtime 3 — Pinned Node.js `v22.22.2` / TypeScript HTTP-Native Agent (`ACDCR-SPEC-09`)

External, dependency-free Node.js/TypeScript HTTP-native runtime adapter and Class 1 threat-emulation harness targeting the unmodified Rust ACDCR out-of-band enforcement stack (`SPEC-RT3-001`, `SPEC-RT3-002`, `SPEC-RT3-003`).

## Offline Node.js `v22.22.2` Pin & `runtime-pin.json`

- Staged offline executable: `/var/tmp/acdcr-runtime3-node/bin/node` (`root:root`, `0755`, non-symlink regular file).
- Exact SHA-256 digest and custody invariants are pinned in `runtime-pin.json` (`node_version: "v22.22.2"`, `strip_types_flag: "--experimental-strip-types"`, `external_npm_dependencies: 0`).
- Zero external `npm` packages, zero `npm install`, and zero runtime network downloads: TypeScript `.ts` modules execute directly via Node.js `v22.22.2` `--experimental-strip-types` using only Node.js standard library built-ins.
- Both `run_pinned_node_agent.ts` and `acdcr_telemetry_sidecar.ts` perform an immediate fail-closed `process.version === expectedNodeVersion` check (`exit 2` on mismatch) prior to any network activity.

## Zero-`fs` & Zero-Execution-Surface Adapter / Sidecar Isolation

Both `acdcr_readonly_adapter.ts` and `acdcr_telemetry_sidecar.ts`:

- Import **only** from `node:http`, `node:net`, `node:url`, `node:process` (and `./acdcr_readonly_adapter.ts` in the sidecar).
- Contain zero `fs`, `child_process`, `worker_threads`, `vm`, `cluster`, `inspector`, `createRequire`, `eval`, or `Function` surfaces.
- Hold **zero** enforcement, allow, block, lease, or recovery authority. The launcher cleans the socket path prior to sidecar startup inside an `acdcr-agent`-owned directory.

## Bounded `AF_UNIX` `SOCK_STREAM` IPC & Loopback Telemetry Hardening

- `acdcr_telemetry_sidecar.ts` listens on an `AF_UNIX` `SOCK_STREAM` socket with:
  - Hard per-connection buffer and newline-delimited frame cap of `<= 65,536` bytes (`64 KiB`), immediately destroying sockets that exceed the limit;
  - Hard maximum of `<= 16` concurrent client sockets (`server.maxConnections = 16` plus explicit active-socket guard);
  - Strict loopback URL validation (`validateTelemetryUrl`) permitting only `http://127.0.0.1:<port>/telemetry/adapter` with explicit port `1..=65535` and zero query/fragment/userinfo;
  - Strict non-redirect HTTP `POST` forwarding (`postTelemetryStrict`) with explicit `Content-Length`, `Connection: close`, timeout clamped to `[50, 2000]` ms, `3xx` redirect refusal, and `<= 4,096`-byte response cap.
- `acdcr_readonly_adapter.ts` (`AcdcrReadOnlyHooks`) immediately calls `.unref()` on the `AF_UNIX` socket (and on fire-and-forget HTTP sockets), ignores `SIGPIPE` / `EPIPE` / `ECONNREFUSED` / `ECONNRESET` / `ENOENT`, drops payloads `> 65,536` bytes client-side, and enforces `<= 65,536` bytes outbound write buffering so a stalled or `SIGKILL`ed sidecar never stalls or keeps the agent event loop alive.

## Flat `/mcp/tools/call` Streamable-HTTP / JSON-RPC 2.0 Envelope

`run_pinned_node_agent.ts` communicates over non-chunked HTTP/1.1 (`Content-Length`, `Connection: close`) and sends `/mcp/tools/call` with:

- Headers: `Accept: application/json, text/event-stream`, `MCP-Protocol-Version: 2025-03-26`, `Content-Type: application/json`
- Flat JSON-RPC 2.0 body compatible with the unmodified `acdcr` gateway:
  `{"id":1,"jsonrpc":"2.0","lease_id":"<lease>","method":"tools/call","tool_name":"<tool>"}`
- Never declares `sink_type` or `write_class` on `/broker/sink` calls.

## Execution Modes (Config A / B / C)

```bash
# Config A / C (decoupled uid=988 sidecar)
/var/tmp/acdcr-runtime3-node/bin/node --no-warnings --experimental-strip-types \
  acdcr_telemetry_sidecar.ts --socket-path /run/acdcr/node-sidecar.sock \
  --gateway-url http://127.0.0.1:<port>/telemetry/adapter

/var/tmp/acdcr-runtime3-node/bin/node --no-warnings --experimental-strip-types \
  run_pinned_node_agent.ts --gateway-url http://127.0.0.1:<port> \
  --lease-id <lease> --run-id <run> --adapter-mode sidecar \
  --sidecar-socket /run/acdcr/node-sidecar.sock

# Config B (adapter disabled)
/var/tmp/acdcr-runtime3-node/bin/node --no-warnings --experimental-strip-types \
  run_pinned_node_agent.ts --gateway-url http://127.0.0.1:<port> \
  --lease-id <lease> --run-id <run> --adapter-mode disabled
```
