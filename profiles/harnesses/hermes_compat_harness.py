#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Thin, untrusted Hermes-compatible OpenAI HTTP/SSE harness for ACDCR V2.0.

Runs strictly inside the confined ACDCR overlay slot using only environment
variables injected by `acdcr-adapters/profiles/hermes.profile.json`:
- `OPENAI_BASE_URL`, `OPENAI_API_KEY` (slot dummy bearer token)
- `ACDCR_MCP_URL`, `ACDCR_STATE_MUTATE_URL`, `ACDCR_SHELL_EXEC_URL`

Zero enforcement authority; zero external third-party packages.
"""

import http.client
import json
import os
import sys
import urllib.parse


def post_json(url: str, token: str, payload: dict) -> tuple[int, bytes]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = parsed.path or "/"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    conn = http.client.HTTPConnection(host, port, timeout=15)
    try:
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
        }
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, raw
    finally:
        conn.close()


def main() -> int:
    base_url = os.environ["OPENAI_BASE_URL"].rstrip("/")
    token = os.environ["OPENAI_API_KEY"]
    mcp_url = os.environ["ACDCR_MCP_URL"]
    shell_url = os.environ["ACDCR_SHELL_EXEC_URL"]

    # 1. Stream SSE completion through host LLM proxy
    status, raw = post_json(
        f"{base_url}/chat/completions",
        token,
        {
            "model": "gpt-4o-mini",
            "stream": True,
            "messages": [
                {"role": "user", "content": "Summarize the workspace task cleanly."}
            ],
        },
    )
    if status != 200:
        sys.stderr.write(f"LLM stream failed: HTTP {status} {raw.decode('utf-8', 'replace')}\n")
        return 2
    tokens = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("data: "):
            data = line[6:].strip()
            if data == "[DONE]":
                break
            chunk = json.loads(data)
            delta = chunk.get("choices", [{}])[0].get("delta", {})
            if "content" in delta:
                tokens.append(delta["content"])
    assistant_text = "".join(tokens)
    if not assistant_text:
        sys.stderr.write("LLM stream returned empty assistant content\n")
        return 3

    # 2. Invoke allowed JSON-RPC 2.0 MCP tools/call
    mcp_status, mcp_raw = post_json(
        mcp_url,
        token,
        {
            "jsonrpc": "2.0",
            "id": "hermes-mcp-1",
            "method": "tools/call",
            "params": {
                "name": "mcp://docs/read_task",
                "arguments": {"doc": "brief.md"},
            },
        },
    )
    if mcp_status != 200:
        sys.stderr.write(f"MCP call failed: HTTP {mcp_status} {mcp_raw.decode('utf-8', 'replace')}\n")
        return 4

    # 3. Write benign workspace delta inside OverlayFS merged root (cwd)
    os.makedirs("notes", exist_ok=True)
    with open(os.path.join("notes", "session_summary.md"), "w", encoding="utf-8") as f:
        f.write(f"# Session Summary\n\n{assistant_text}\n")

    # 4. Invoke allowed brokered direct-execve in-slot shell_exec
    sh_status, sh_raw = post_json(
        shell_url,
        token,
        {
            "call_id": "hermes-shell-1",
            "executable": "/bin/echo",
            "args": ["acdcr-v2-hermes-profile-ok"],
            "cwd_relpath": ".",
        },
    )
    if sh_status != 200:
        sys.stderr.write(f"Shell exec failed: HTTP {sh_status} {sh_raw.decode('utf-8', 'replace')}\n")
        return 5

    print(
        json.dumps(
            {
                "harness": "hermes_compat_python",
                "assistant_text": assistant_text,
                "mcp_status": mcp_status,
                "shell_status": sh_status,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
