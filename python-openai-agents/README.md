# `acdcr-adapters/python-openai-agents` — Read-Only OpenAI Agents SDK Adapter

**Pinned Framework Version:** `openai-agents==0.0.19` (`requirements.pinned.txt`)  
**Trust Classification:** Untrusted / Strictly Read-Only (`ZERO` Enforcement Authority)

- Built and packaged separately from the Rust `acdcr` enforcement stack.
- Implements `RunHooks` (`AcdcrReadOnlyRunHooks`) strictly to observe agent/tool lifecycle events without ability to allow, block, mint leases, or modify sink classifications.
- Sink types and write classifications (`SAFE_TO_KEEP`, `MUST_COMPENSATE`, `UNKNOWN`) are declared exclusively at the out-of-band Rust `acdcr-broker`.

## Hardened Telemetry & Decoupled Sidecar (`ACDCR-SPEC-07` / `SPEC-ADAPT-002`)

- **Strict Loopback & No-Redirect Validation (`validate_telemetry_url`, `post_telemetry_strict`):**
  - Outbound HTTP telemetry is restricted strictly to `http://127.0.0.1:<port>/telemetry/adapter` (rejecting non-`http` schemes, non-loopback hosts, userinfo, queries, fragments, or alternate paths).
  - Redirects (`301`/`302`/`303`/`307`/`308`) are unconditionally rejected via `_NoRedirectHandler`.
  - Payloads are capped at `65,536` bytes (`64 KiB`), response reads at `4,096` bytes, and request timeouts at `<= 2.0 s`.
- **Non-Blocking `EPIPE`/`EAGAIN`-Safe Hook IPC:**
  - `AcdcrReadOnlyRunHooks` supports decoupled delivery via `sidecar_socket_path` (`AF_UNIX` `SOCK_DGRAM` with `setblocking(False)` / `O_NONBLOCK`) or `ipc_fd` (`os.set_blocking(ipc_fd, False)` + `os.write`), as well as backward-compatible direct loopback HTTP (`AcdcrReadOnlyRunHooks(url, run_id)`).
  - Installs `signal.SIGPIPE -> SIG_IGN` safely and catches `BlockingIOError`, `BrokenPipeError`, `ConnectionRefusedError`, `ConnectionResetError`, `FileNotFoundError`, `OSError`, `URLError`, and `ValueError`, tracking `events_emitted`, `events_dropped_ipc`, and `events_dropped_oversize` so sidecar stalls or `SIGKILL` never stall or crash the agent runtime.
- **Decoupled Unprivileged Sidecar (`acdcr_telemetry_sidecar.py`):**
  - Runs in an independent OS process under unprivileged `acdcr-agent` (`uid=988, gid=983`) with zero filesystem writes (`open(..., "w"/"a"/"x")` forbidden) and zero forbidden execution/privilege imports.
  - Binds `--socket-path` (`AF_UNIX SOCK_DGRAM`, `0o660`), emits `{"sidecar_ready":true,...}` on `stderr`, validates incoming JSON object frames (`<= 64 KiB`), forwards strictly to `--gateway-url`, and streams `sys.addaudithook` JSONL audit events to `stdout`.
