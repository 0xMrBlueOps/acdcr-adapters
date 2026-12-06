# SPDX-License-Identifier: Apache-2.0
"""Strictly Read-Only Telemetry Adapter for OpenAI Agents SDK (`openai-agents`).

TRUST BOUNDARY INVARIANT:
- Built and maintained separately from the Rust ACDCR enforcement stack.
- Holds ZERO enforcement, allow, block, lease, or recovery authority.
- Treated as untrusted telemetry by ACDCR (`ACDCR-SPEC-00`); disabling or tampering with
  this adapter has zero effect on out-of-band Broker, Detector, Supervisor, or Verifier guarantees.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from agents.lifecycle import RunHooks


class AcdcrReadOnlyRunHooks(RunHooks):
    """Read-only observer forwarding untrusted lifecycle context to ACDCR telemetry ingress."""

    def __init__(self, telemetry_endpoint_url: str, run_id: str) -> None:
        self._url = telemetry_endpoint_url
        self._run_id = run_id
        self.events_emitted: int = 0

    def _emit_untrusted(self, hook_event: str, detail: str) -> None:
        payload = json.dumps({
            "adapter": "python-openai-agents-readonly",
            "authority": "NONE_UNTRUSTED_READ_ONLY",
            "detail": detail,
            "hook_event": hook_event,
            "run_id": self._run_id,
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as _:
                self.events_emitted += 1
        except Exception:
            # Adapter failures never affect enforcement or grant bypasses.
            pass

    async def on_agent_start(self, context: Any, agent: Any, *args: Any, **kwargs: Any) -> None:
        self._emit_untrusted("on_agent_start", getattr(agent, "name", "unknown"))

    async def on_tool_start(self, context: Any, agent: Any, tool: Any, *args: Any, **kwargs: Any) -> None:
        self._emit_untrusted("on_tool_start", getattr(tool, "name", "unknown"))

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: str, *args: Any, **kwargs: Any) -> None:
        self._emit_untrusted("on_tool_end", f"{getattr(tool, 'name', 'unknown')}:{len(str(result))}b")

    async def on_agent_end(self, context: Any, agent: Any, output: Any, *args: Any, **kwargs: Any) -> None:
        self._emit_untrusted("on_agent_end", str(output)[:120])
