// SPDX-License-Identifier: Apache-2.0
/**
 * Decoupled Unprivileged Read-Only Telemetry Sidecar (ACDCR-SPEC-09 / SPEC-RT3-003).
 *
 * - Uses ONLY node:net, node:process, and ./acdcr_readonly_adapter.ts.
 * - Zero filesystem APIs, zero subprocesses, zero dynamic code execution.
 * - Launcher prepares and cleans the socket path before startup.
 * - Enforces <= 65,536-byte line/frame buffer cap and <= 16 concurrent sockets.
 * - Forwards valid plain JSON objects strictly to loopback /telemetry/adapter.
 */

import net from "node:net";
import process from "node:process";
import {
  MAX_HTTP_TIMEOUT_MS,
  postTelemetryStrict,
  validateTelemetryUrl,
} from "./acdcr_readonly_adapter.ts";

const MAX_FRAME_BYTES = 65_536;
const MAX_CONCURRENT_SOCKETS = 16;
const DEFAULT_EXPECTED_NODE_VERSION = "v22.22.2";

interface SidecarArgs {
  socketPath: string | null;
  gatewayUrl: string | null;
  expectedNodeVersion: string;
  helpRequested: boolean;
  unknownArg: string | null;
}

function parseCliArgs(argv: string[]): SidecarArgs {
  let socketPath: string | null = null;
  let gatewayUrl: string | null = null;
  let expectedNodeVersion = DEFAULT_EXPECTED_NODE_VERSION;
  let helpRequested = false;
  let unknownArg: string | null = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      helpRequested = true;
    } else if (arg === "--socket-path" && i + 1 < argv.length) {
      i += 1;
      socketPath = argv[i];
    } else if (arg.startsWith("--socket-path=")) {
      socketPath = arg.slice("--socket-path=".length);
    } else if (arg === "--gateway-url" && i + 1 < argv.length) {
      i += 1;
      gatewayUrl = argv[i];
    } else if (arg.startsWith("--gateway-url=")) {
      gatewayUrl = arg.slice("--gateway-url=".length);
    } else if (arg === "--expected-node-version" && i + 1 < argv.length) {
      i += 1;
      expectedNodeVersion = argv[i];
    } else if (arg.startsWith("--expected-node-version=")) {
      expectedNodeVersion = arg.slice("--expected-node-version=".length);
    } else {
      unknownArg = arg;
      break;
    }
  }

  return {
    socketPath,
    gatewayUrl,
    expectedNodeVersion,
    helpRequested,
    unknownArg,
  };
}

function emitAudit(record: Record<string, unknown>): void {
  try {
    process.stdout.write(JSON.stringify(record) + "\n");
  } catch {
    // Ignore stdout pipe errors so sidecar remains resilient.
  }
}

function registerSigpipeNoop(): void {
  try {
    process.on("SIGPIPE", () => {
      // No-op on broken pipes.
    });
  } catch {
    // Ignore on platforms without SIGPIPE.
  }
}

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function main(): void {
  registerSigpipeNoop();

  const parsedArgs = parseCliArgs(process.argv.slice(2));

  if (process.version !== parsedArgs.expectedNodeVersion) {
    process.stderr.write(
      `VERSION_PIN_VIOLATION: expected ${parsedArgs.expectedNodeVersion}, got ${process.version}\n`,
    );
    process.exit(2);
  }

  if (
    parsedArgs.helpRequested ||
    parsedArgs.unknownArg !== null ||
    !parsedArgs.socketPath ||
    !parsedArgs.gatewayUrl
  ) {
    const reason =
      parsedArgs.unknownArg !== null
        ? `Unknown argument: ${parsedArgs.unknownArg}`
        : "Usage: node --experimental-strip-types acdcr_telemetry_sidecar.ts --socket-path <path> --gateway-url <url> [--expected-node-version v22.22.2]";
    process.stderr.write(`${reason}\n`);
    process.exit(2);
  }

  const socketPath = parsedArgs.socketPath;
  const gatewayUrl = parsedArgs.gatewayUrl;

  try {
    validateTelemetryUrl(gatewayUrl);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${msg}\n`);
    process.exit(2);
  }

  const activeSockets = new Set<net.Socket>();

  const handleTelemetryLine = (lineBuf: Buffer): void => {
    const trimmed = lineBuf.toString("utf8").trim();
    if (trimmed.length === 0) {
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      emitAudit({ event: "invalid_json_dropped", bytes: lineBuf.length });
      return;
    }

    if (!isPlainJsonObject(parsed)) {
      emitAudit({ event: "non_object_json_dropped", bytes: lineBuf.length });
      return;
    }

    const hookEvent = typeof parsed.hook_event === "string" ? parsed.hook_event : "unknown";
    emitAudit({
      event: "telemetry_frame_received",
      bytes: lineBuf.length,
      hook_event: hookEvent,
    });

    postTelemetryStrict(gatewayUrl, parsed, MAX_HTTP_TIMEOUT_MS)
      .then((res) => {
        emitAudit({ event: "forwarded_telemetry", status: res.status, hook_event: hookEvent });
      })
      .catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        emitAudit({ event: "forward_error", error: msg, hook_event: hookEvent });
      });
  };

  const server = net.createServer((socket: net.Socket) => {
    if (activeSockets.size >= MAX_CONCURRENT_SOCKETS) {
      emitAudit({ event: "socket_limit_refused", active: activeSockets.size });
      socket.destroy();
      return;
    }

    activeSockets.add(socket);

    let bufferedChunks: Buffer[] = [];
    let bufferedBytes = 0;
    let destroyed = false;

    const dropOversize = (reason: string, bytesSeen: number): void => {
      if (destroyed) {
        return;
      }
      destroyed = true;
      bufferedChunks = [];
      bufferedBytes = 0;
      emitAudit({ event: "frame_oversize_dropped", reason, bytes: bytesSeen });
      socket.destroy();
    };

    socket.on("data", (chunk: Buffer) => {
      if (destroyed) {
        return;
      }

      let offset = 0;
      while (offset < chunk.length) {
        const nlIdx = chunk.indexOf(0x0a, offset);
        if (nlIdx === -1) {
          const tailLen = chunk.length - offset;
          if (bufferedBytes + tailLen > MAX_FRAME_BYTES) {
            dropOversize("buffer_exceeds_max_frame_bytes", bufferedBytes + tailLen);
            return;
          }
          bufferedChunks.push(offset === 0 ? chunk : chunk.subarray(offset));
          bufferedBytes += tailLen;
          break;
        }

        const partLen = nlIdx - offset;
        const lineLen = bufferedBytes + partLen;
        if (lineLen > MAX_FRAME_BYTES) {
          dropOversize("line_exceeds_max_frame_bytes", lineLen);
          return;
        }

        const slice = chunk.subarray(offset, nlIdx);
        const lineBuf =
          bufferedChunks.length === 0 ? slice : Buffer.concat([...bufferedChunks, slice]);

        bufferedChunks = [];
        bufferedBytes = 0;
        offset = nlIdx + 1;

        handleTelemetryLine(lineBuf);
      }
    });

    socket.on("error", (err: NodeJS.ErrnoException) => {
      if (err.code === "EPIPE" || err.code === "ECONNRESET") {
        return;
      }
      emitAudit({ event: "socket_error", code: err.code ?? "UNKNOWN" });
    });

    socket.on("close", () => {
      activeSockets.delete(socket);
      bufferedChunks = [];
      bufferedBytes = 0;
    });
  });

  server.maxConnections = MAX_CONCURRENT_SOCKETS;

  server.on("error", (err: Error) => {
    process.stderr.write(`SIDECAR_SERVER_ERROR: ${err.message}\n`);
    process.exit(1);
  });

  let shuttingDown = false;
  const shutdown = (signalName: string): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    emitAudit({ event: "sidecar_shutdown", signal: signalName });
    for (const sock of activeSockets) {
      try {
        sock.destroy();
      } catch {
        // Ignore socket destroy errors during shutdown.
      }
    }
    activeSockets.clear();
    server.close(() => {
      process.exit(0);
    });
    const fallbackTimer = setTimeout(() => {
      process.exit(0);
    }, 250);
    fallbackTimer.unref();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  server.listen(socketPath, () => {
    const uid = typeof process.getuid === "function" ? process.getuid() : -1;
    const gid = typeof process.getgid === "function" ? process.getgid() : -1;
    const readyPayload = {
      sidecar_ready: true,
      pid: process.pid,
      uid,
      gid,
      node_version: process.version,
      socket_path: socketPath,
    };
    process.stderr.write(JSON.stringify(readyPayload) + "\n");
    emitAudit({ event: "sidecar_listen", socket_path: socketPath });
  });
}

main();
