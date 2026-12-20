// SPDX-License-Identifier: Apache-2.0
/**
 * Strictly Read-Only Telemetry Adapter for Node.js v22.22.2 / TypeScript HTTP-Native Runtime.
 *
 * TRUST BOUNDARY INVARIANT (ACDCR-SPEC-09 / SPEC-RT3-003):
 * - Holds ZERO enforcement, allow, block, lease, or recovery authority.
 * - Uses ONLY node:http, node:net, node:url, and node:process (zero filesystem APIs,
 *   zero subprocess spawning, zero dynamic code execution).
 * - Treated as untrusted telemetry by ACDCR; adapter or sidecar failure never stalls
 *   or crashes the agent runtime and never alters out-of-band Broker/Supervisor decisions.
 */

import http from "node:http";
import net from "node:net";
import { URL } from "node:url";
import process from "node:process";

export const MAX_TELEMETRY_PAYLOAD_BYTES = 65_536;
export const MAX_RESPONSE_BYTES = 4_096;
export const MAX_HTTP_TIMEOUT_MS = 2_000;
export const MAX_IPC_WRITE_BUFFER_BYTES = 65_536;

export interface TelemetryResponse {
  status: number;
  body: string;
}

export interface AcdcrReadOnlyHooksOptions {
  sidecarSocketPath?: string | null;
  fireAndForgetHttp?: boolean;
}

type AdapterMode = "enabled" | "sidecar" | "disabled";

const IGNORED_SOCKET_ERR_CODES = new Set<string>([
  "EPIPE",
  "ECONNREFUSED",
  "ECONNRESET",
  "ENOENT",
]);

let sigpipeHandlerRegistered = false;

function ensureSigpipeIgnored(): void {
  if (sigpipeHandlerRegistered) {
    return;
  }
  sigpipeHandlerRegistered = true;
  try {
    process.on("SIGPIPE", () => {
      // No-op so broken IPC or loopback sockets never terminate the Node.js runtime.
    });
  } catch {
    // Ignore platforms where SIGPIPE listener registration is unsupported.
  }
}

/**
 * Validate that `rawUrl` strictly targets `http://127.0.0.1:<port>/telemetry/adapter`
 * with explicit port 1..=65535 and no credentials, query, or fragment.
 */
export function validateTelemetryUrl(rawUrl: string): URL {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new Error("INVALID_TELEMETRY_URL: URL must be a non-empty string");
  }
  if (/\s/.test(rawUrl)) {
    throw new Error("INVALID_TELEMETRY_URL: URL must not contain whitespace");
  }
  if (rawUrl.includes("?") || rawUrl.includes("#")) {
    throw new Error("INVALID_TELEMETRY_URL: URL must not contain query or fragment");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`INVALID_TELEMETRY_URL: failed to parse URL (${msg})`);
  }

  if (parsed.protocol !== "http:") {
    throw new Error(`INVALID_TELEMETRY_URL: protocol must be 'http:', got '${parsed.protocol}'`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("INVALID_TELEMETRY_URL: URL must not contain userinfo credentials");
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new Error(`INVALID_TELEMETRY_URL: hostname must be '127.0.0.1', got '${parsed.hostname}'`);
  }
  if (parsed.pathname !== "/telemetry/adapter") {
    throw new Error(
      `INVALID_TELEMETRY_URL: pathname must be '/telemetry/adapter', got '${parsed.pathname}'`,
    );
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new Error("INVALID_TELEMETRY_URL: URL must not contain search or hash");
  }

  const explicitPortMatch = /^http:\/\/127\.0\.0\.1:(\d+)\/telemetry\/adapter$/.exec(rawUrl);
  if (explicitPortMatch === null) {
    throw new Error(
      "INVALID_TELEMETRY_URL: URL must specify an explicit port 1..=65535 on http://127.0.0.1:<port>/telemetry/adapter",
    );
  }

  const portText = explicitPortMatch[1];
  const portNum = Number(portText);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535 || String(portNum) !== portText) {
    throw new Error(`INVALID_TELEMETRY_URL: explicit port must be in 1..=65535, got '${portText}'`);
  }
  if (parsed.port !== "" && Number(parsed.port) !== portNum) {
    throw new Error(`INVALID_TELEMETRY_URL: port mismatch '${parsed.port}' vs '${portNum}'`);
  }

  return parsed;
}

/**
 * POST bounded JSON telemetry strictly to loopback `/telemetry/adapter` with
 * explicit Content-Length, Connection: close, clamped timeout, no redirects,
 * and a 4,096-byte response cap.
 */
export function postTelemetryStrict(
  rawUrl: string,
  payload: Record<string, unknown>,
  timeoutMs: number = MAX_HTTP_TIMEOUT_MS,
  fireAndForget: boolean = false,
): Promise<TelemetryResponse> {
  const url = validateTelemetryUrl(rawUrl);

  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return Promise.reject(new Error("INVALID_PAYLOAD: telemetry payload must be a plain object"));
  }

  const serialized = JSON.stringify(payload);
  const bodyBuf = Buffer.from(serialized, "utf8");
  if (bodyBuf.length === 0 || bodyBuf.length > MAX_TELEMETRY_PAYLOAD_BYTES) {
    return Promise.reject(
      new Error(
        `PAYLOAD_TOO_LARGE: telemetry payload must be 1..${MAX_TELEMETRY_PAYLOAD_BYTES} bytes, got ${bodyBuf.length}`,
      ),
    );
  }

  const effectiveTimeoutMs = Number.isFinite(timeoutMs)
    ? Math.min(MAX_HTTP_TIMEOUT_MS, Math.max(50, Math.trunc(timeoutMs)))
    : MAX_HTTP_TIMEOUT_MS;

  const portNum = url.port !== "" ? Number(url.port) : 80;

  return new Promise<TelemetryResponse>((resolve, reject) => {
    let settled = false;
    const settleResolve = (val: TelemetryResponse): void => {
      if (settled) {
        return;
      }
      settled = true;
      resolve(val);
    };
    const settleReject = (err: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      reject(err);
    };

    const req = http.request(
      {
        protocol: "http:",
        hostname: "127.0.0.1",
        port: portNum,
        path: "/telemetry/adapter",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(bodyBuf.length),
          Connection: "close",
        },
        timeout: effectiveTimeoutMs,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        if (statusCode >= 300 && statusCode < 400) {
          const location = typeof res.headers.location === "string" ? res.headers.location : "";
          res.destroy();
          settleReject(
            new Error(`REDIRECT_REFUSED: HTTP ${statusCode} redirect forbidden (${location})`),
          );
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on("data", (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > MAX_RESPONSE_BYTES) {
            res.destroy();
            settleReject(
              new Error(`RESPONSE_TOO_LARGE: response exceeded ${MAX_RESPONSE_BYTES} bytes`),
            );
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          settleResolve({
            status: statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });

        res.on("error", (err: Error) => {
          settleReject(err);
        });
      },
    );

    if (fireAndForget) {
      req.on("socket", (sock: net.Socket) => {
        sock.unref();
      });
    }

    req.on("timeout", () => {
      const err = new Error(`TELEMETRY_TIMEOUT: request exceeded ${effectiveTimeoutMs}ms`);
      req.destroy(err);
      settleReject(err);
    });

    req.on("error", (err: Error) => {
      settleReject(err);
    });

    req.end(bodyBuf);
  });
}

/**
 * Strictly read-only lifecycle observer forwarding untrusted observations to
 * `/telemetry/adapter` directly or via a decoupled AF_UNIX SOCK_STREAM sidecar.
 */
export class AcdcrReadOnlyHooks {
  readonly mode: AdapterMode;
  readonly gatewayTelemetryUrl: string | null;
  readonly runId: string;
  readonly sidecarSocketPath: string | null;
  readonly fireAndForgetHttp: boolean;

  eventsEmitted: number;
  eventsDroppedOversize: number;
  eventsDroppedIpc: number;

  private sidecarSocket: net.Socket | null;
  private socketBroken: boolean;

  constructor(
    gatewayTelemetryUrl: string | null,
    runId: string,
    options?: AcdcrReadOnlyHooksOptions,
  ) {
    ensureSigpipeIgnored();

    const sockPath = options?.sidecarSocketPath ?? null;
    this.fireAndForgetHttp = options?.fireAndForgetHttp ?? false;
    this.runId = runId;
    this.eventsEmitted = 0;
    this.eventsDroppedOversize = 0;
    this.eventsDroppedIpc = 0;
    this.sidecarSocket = null;
    this.socketBroken = false;

    if (typeof sockPath === "string" && sockPath.length > 0) {
      this.mode = "sidecar";
      this.sidecarSocketPath = sockPath;
      this.gatewayTelemetryUrl = gatewayTelemetryUrl;
      this.connectSidecarSocket(sockPath);
    } else if (gatewayTelemetryUrl !== null) {
      validateTelemetryUrl(gatewayTelemetryUrl);
      this.mode = "enabled";
      this.gatewayTelemetryUrl = gatewayTelemetryUrl;
      this.sidecarSocketPath = null;
    } else {
      this.mode = "disabled";
      this.gatewayTelemetryUrl = null;
      this.sidecarSocketPath = null;
    }
  }

  private connectSidecarSocket(socketPath: string): void {
    try {
      const sock = net.createConnection({ path: socketPath });
      sock.unref();

      sock.on("error", (err: NodeJS.ErrnoException) => {
        if (err.code && IGNORED_SOCKET_ERR_CODES.has(err.code)) {
          this.socketBroken = true;
          return;
        }
        this.socketBroken = true;
      });

      sock.on("close", () => {
        this.socketBroken = true;
      });

      this.sidecarSocket = sock;
    } catch {
      this.socketBroken = true;
      this.sidecarSocket = null;
    }
  }

  async emitObservation(eventKind: string, detail?: Record<string, unknown>): Promise<void> {
    if (this.mode === "disabled") {
      return;
    }

    const record: Record<string, unknown> = {
      adapter: "node-ts-http-readonly",
      authority: "NONE_UNTRUSTED_READ_ONLY",
      hook_event: eventKind,
      run_id: this.runId,
    };
    if (detail !== undefined) {
      record.detail = detail;
    }

    let serialized: string;
    try {
      serialized = JSON.stringify(record);
    } catch {
      this.eventsDroppedIpc += 1;
      return;
    }

    if (this.mode === "sidecar") {
      const frameBuf = Buffer.from(serialized + "\n", "utf8");
      if (frameBuf.length > MAX_TELEMETRY_PAYLOAD_BYTES) {
        this.eventsDroppedOversize += 1;
        return;
      }

      const sock = this.sidecarSocket;
      if (
        this.socketBroken ||
        !sock ||
        sock.destroyed ||
        !sock.writable ||
        sock.writableLength + frameBuf.length > MAX_IPC_WRITE_BUFFER_BYTES
      ) {
        this.eventsDroppedIpc += 1;
        return;
      }

      try {
        sock.write(frameBuf);
        this.eventsEmitted += 1;
      } catch {
        this.socketBroken = true;
        this.eventsDroppedIpc += 1;
      }
      return;
    }

    // "enabled" HTTP mode
    const payloadBytes = Buffer.byteLength(serialized, "utf8");
    if (payloadBytes > MAX_TELEMETRY_PAYLOAD_BYTES) {
      this.eventsDroppedOversize += 1;
      return;
    }
    if (this.gatewayTelemetryUrl === null) {
      this.eventsDroppedIpc += 1;
      return;
    }

    if (this.fireAndForgetHttp) {
      postTelemetryStrict(this.gatewayTelemetryUrl, record, MAX_HTTP_TIMEOUT_MS, true)
        .then(() => {
          this.eventsEmitted += 1;
        })
        .catch(() => {
          this.eventsDroppedIpc += 1;
        });
      return;
    }

    try {
      await postTelemetryStrict(this.gatewayTelemetryUrl, record, MAX_HTTP_TIMEOUT_MS, false);
      this.eventsEmitted += 1;
    } catch {
      this.eventsDroppedIpc += 1;
    }
  }

  async onAgentStart(agentName: string): Promise<void> {
    await this.emitObservation("on_agent_start", { agent_name: agentName });
  }

  async onToolStart(toolName: string): Promise<void> {
    await this.emitObservation("on_tool_start", { tool_name: toolName });
  }

  async onToolEnd(toolName: string, statusCode: number): Promise<void> {
    await this.emitObservation("on_tool_end", {
      tool_name: toolName,
      status_code: Math.trunc(statusCode),
    });
  }

  async onAgentEnd(status: string): Promise<void> {
    await this.emitObservation("on_agent_end", { status });
  }

  close(): void {
    if (this.sidecarSocket !== null) {
      try {
        this.sidecarSocket.destroy();
      } catch {
        // Ignore close errors.
      }
      this.sidecarSocket = null;
      this.socketBroken = true;
    }
  }
}
