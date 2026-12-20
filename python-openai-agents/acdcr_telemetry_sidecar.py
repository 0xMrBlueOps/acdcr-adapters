#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Decoupled Unprivileged Read-Only Telemetry Sidecar (`SPEC-ADAPT-002` & `SPEC-ADAPT-005`).

Runs in a separate unprivileged process (`acdcr-agent`) from both the Rust
enforcement stack and the agent runtime:
- Receives bounded JSON telemetry datagrams over `AF_UNIX` `SOCK_DGRAM`.
- Forwards valid JSON object frames strictly to `http://127.0.0.1:<port>/telemetry/adapter`
  with redirects disabled and bounded timeout/response reads.
- Emits `sys.addaudithook` JSONL events to `sys.stdout` (never writes files directly).
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import urllib.error
from typing import Any

from acdcr_readonly_adapter import (
    MAX_HTTP_TIMEOUT_S,
    MAX_TELEMETRY_PAYLOAD_BYTES,
    post_telemetry_strict,
    validate_telemetry_url,
)

_in_audit = False


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    """Emit Python runtime audit events as JSONL on stdout without file writes."""
    global _in_audit
    if _in_audit:
        return
    _in_audit = True
    try:
        summary = [repr(arg)[:120] for arg in args[:4]]
        record = json.dumps(
            {"event": event, "args_summary": summary},
            separators=(",", ":"),
        )
        sys.stdout.write(record + "\n")
        sys.stdout.flush()
    except Exception:
        pass
    finally:
        _in_audit = False


def _is_valid_telemetry_frame(frame: bytes) -> bool:
    """Return True iff `frame` is non-empty, <= 64 KiB, valid UTF-8, and a JSON object."""
    if not frame or len(frame) > MAX_TELEMETRY_PAYLOAD_BYTES:
        return False
    try:
        decoded = frame.decode("utf-8")
        parsed = json.loads(decoded)
    except (UnicodeDecodeError, ValueError):
        return False
    return isinstance(parsed, dict)


def _handle_sigterm(_signum: int, _frame: Any) -> None:
    raise SystemExit(0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ACDCR Read-Only Telemetry Sidecar")
    parser.add_argument("--socket-path", required=True, help="AF_UNIX SOCK_DGRAM path to bind")
    parser.add_argument(
        "--gateway-url",
        required=True,
        help="Strict loopback target URL (http://127.0.0.1:<port>/telemetry/adapter)",
    )
    args = parser.parse_args(argv)

    sys.addaudithook(_audit_hook)

    try:
        gateway_url = validate_telemetry_url(args.gateway_url)
    except ValueError as exc:
        sys.stderr.write(f"INVALID_GATEWAY_URL: {exc}\n")
        sys.stderr.flush()
        return 2

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sigterm)

    try:
        os.unlink(args.socket_path)
    except OSError:
        pass

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.bind(args.socket_path)
        os.chmod(args.socket_path, 0o660)

        ready_payload = json.dumps(
            {
                "sidecar_ready": True,
                "pid": os.getpid(),
                "uid": os.getuid(),
                "gid": os.getgid(),
            },
            separators=(",", ":"),
        )
        sys.stderr.write(ready_payload + "\n")
        sys.stderr.flush()

        while True:
            frame = sock.recv(MAX_TELEMETRY_PAYLOAD_BYTES + 1)
            if not _is_valid_telemetry_frame(frame):
                continue
            try:
                post_telemetry_strict(gateway_url, frame, timeout=MAX_HTTP_TIMEOUT_S)
            except (urllib.error.URLError, OSError, ValueError):
                # Transient gateway failures never crash or stall the sidecar loop.
                pass
    except (KeyboardInterrupt, SystemExit):
        return 0
    finally:
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
