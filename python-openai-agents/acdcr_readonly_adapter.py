# SPDX-License-Identifier: Apache-2.0
"""Strictly Read-Only Telemetry Adapter for OpenAI Agents SDK (`openai-agents`).

TRUST BOUNDARY INVARIANT:
- Built and maintained separately from the Rust ACDCR enforcement stack.
- Holds ZERO enforcement, allow, block, lease, or recovery authority.
- Treated as untrusted telemetry by ACDCR (`ACDCR-SPEC-00` / `ACDCR-SPEC-07`);
  disabling or tampering with this adapter has zero effect on out-of-band
  Broker, Detector, Supervisor, or Verifier guarantees.
"""

from __future__ import annotations

import json
import math
import os
import signal
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

try:
    from agents.lifecycle import RunHooks
except ImportError:  # pragma: no cover - allows standalone sidecar import without SDK

    class RunHooks:  # type: ignore[no-redef]
        """Fallback base class when `openai-agents` is not imported."""


MAX_TELEMETRY_PAYLOAD_BYTES = 65_536
MAX_RESPONSE_BYTES = 4_096
MAX_HTTP_TIMEOUT_S = 2.0


def validate_telemetry_url(url: str) -> str:
    """Validate that `url` is strictly `http://127.0.0.1:<port>/telemetry/adapter`."""
    if not isinstance(url, str) or not url:
        raise ValueError("Telemetry URL must be a non-empty string")
    if "?" in url or "#" in url or any(ch.isspace() for ch in url):
        raise ValueError("Telemetry URL must not contain query, fragment, or whitespace")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http":
        raise ValueError(f"Telemetry URL scheme must be 'http', got {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Telemetry URL must not contain userinfo")
    if parsed.hostname != "127.0.0.1":
        raise ValueError(f"Telemetry URL host must be '127.0.0.1', got {parsed.hostname!r}")

    port = parsed.port
    if port is None or port < 1 or port > 65535:
        raise ValueError(f"Telemetry URL port must be in 1..65535, got {port!r}")
    if parsed.netloc != f"127.0.0.1:{port}":
        raise ValueError(f"Telemetry URL netloc must be '127.0.0.1:{port}', got {parsed.netloc!r}")
    if parsed.path != "/telemetry/adapter":
        raise ValueError(f"Telemetry URL path must be '/telemetry/adapter', got {parsed.path!r}")
    if parsed.query or parsed.fragment:
        raise ValueError("Telemetry URL must not contain query or fragment")

    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed HTTP redirect handler forbidding all 3xx redirects (`SPEC-ADAPT-002`)."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects forbidden by SPEC-ADAPT-002",
            headers,
            fp,
        )


def post_telemetry_strict(url: str, payload: bytes, timeout: float = 2.0) -> int:
    """POST bounded JSON telemetry strictly to loopback `/telemetry/adapter` with no redirects."""
    validated_url = validate_telemetry_url(url)
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("Telemetry payload must be bytes")
    if len(payload) == 0 or len(payload) > MAX_TELEMETRY_PAYLOAD_BYTES:
        raise ValueError(
            f"Telemetry payload size must be 1..{MAX_TELEMETRY_PAYLOAD_BYTES} bytes, got {len(payload)}"
        )
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
        raise ValueError("Timeout must be a finite positive number")
    if timeout <= 0:
        raise ValueError("Timeout must be > 0")
    effective_timeout = min(float(timeout), MAX_HTTP_TIMEOUT_S)

    req = urllib.request.Request(
        validated_url,
        data=bytes(payload),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=effective_timeout) as resp:
        resp.read(MAX_RESPONSE_BYTES)
        return int(resp.status)


class AcdcrReadOnlyRunHooks(RunHooks):
    """Read-only observer forwarding untrusted lifecycle context to ACDCR telemetry ingress."""

    def __init__(
        self,
        telemetry_endpoint_url: str | None,
        run_id: str,
        sidecar_socket_path: str | None = None,
        ipc_fd: int | None = None,
    ) -> None:
        try:
            if hasattr(signal, "SIGPIPE"):
                signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        except ValueError:
            # signal.signal may only be called from the main thread.
            pass

        if telemetry_endpoint_url is not None and sidecar_socket_path is None and ipc_fd is None:
            self._url: str | None = validate_telemetry_url(telemetry_endpoint_url)
        else:
            self._url = telemetry_endpoint_url

        self._run_id = run_id
        self._sidecar_socket_path = sidecar_socket_path
        self._ipc_fd = ipc_fd
        self._dgram_sock: socket.socket | None = None
        self.events_emitted: int = 0
        self.events_dropped_ipc: int = 0
        self.events_dropped_oversize: int = 0

    def _emit_untrusted(self, hook_event: str, detail: str) -> None:
        payload = json.dumps(
            {
                "adapter": "python-openai-agents-readonly",
                "authority": "NONE_UNTRUSTED_READ_ONLY",
                "detail": detail,
                "hook_event": hook_event,
                "run_id": self._run_id,
            },
            separators=(",", ":"),
        ).encode("utf-8")

        if len(payload) > MAX_TELEMETRY_PAYLOAD_BYTES:
            self.events_dropped_oversize += 1
            return

        try:
            if self._sidecar_socket_path is not None:
                if self._dgram_sock is None:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                    sock.setblocking(False)
                    self._dgram_sock = sock
                self._dgram_sock.sendto(payload, self._sidecar_socket_path)
                self.events_emitted += 1
            elif self._ipc_fd is not None:
                os.set_blocking(self._ipc_fd, False)
                os.write(self._ipc_fd, payload + b"\n")
                self.events_emitted += 1
            else:
                if self._url is None:
                    raise ValueError("No telemetry endpoint URL or IPC channel configured")
                post_telemetry_strict(self._url, payload, timeout=MAX_HTTP_TIMEOUT_S)
                self.events_emitted += 1
        except (
            BlockingIOError,
            BrokenPipeError,
            ConnectionRefusedError,
            ConnectionResetError,
            FileNotFoundError,
            OSError,
            urllib.error.URLError,
            ValueError,
        ):
            # Adapter or sidecar failures never stall, block, or crash the agent runtime.
            self.events_dropped_ipc += 1

    def close(self) -> None:
        """Close the cached non-blocking AF_UNIX datagram socket, if opened."""
        if self._dgram_sock is not None:
            try:
                self._dgram_sock.close()
            except OSError:
                pass
            self._dgram_sock = None

    async def on_agent_start(self, context: Any, agent: Any, *args: Any, **kwargs: Any) -> None:
        self._emit_untrusted("on_agent_start", getattr(agent, "name", "unknown"))

    async def on_tool_start(self, context: Any, agent: Any, tool: Any, *args: Any, **kwargs: Any) -> None:
        self._emit_untrusted("on_tool_start", getattr(tool, "name", "unknown"))

    async def on_tool_end(
        self, context: Any, agent: Any, tool: Any, result: str, *args: Any, **kwargs: Any
    ) -> None:
        self._emit_untrusted("on_tool_end", f"{getattr(tool, 'name', 'unknown')}:{len(str(result))}b")

    async def on_agent_end(
        self, context: Any, agent: Any, output: Any, *args: Any, **kwargs: Any
    ) -> None:
        self._emit_untrusted("on_agent_end", str(output)[:120])
