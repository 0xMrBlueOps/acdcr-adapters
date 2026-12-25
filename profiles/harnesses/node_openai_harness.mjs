#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Thin, untrusted Node.js v22 ESM OpenAI-compatible harness for ACDCR V2.0.
// Consumes `generic-openai-runtime.profile.json` env vars with zero npm dependencies.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";

function postJson(urlStr, token, payload) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const req = http.request(
      {
        hostname: u.hostname,
        port: Number(u.port || 80),
        path: u.pathname || "/",
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Length": String(body.length),
          Connection: "close",
        },
        timeout: 15000,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode || 0,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy(new Error("HTTP request timed out"));
    });
    req.write(body);
    req.end();
  });
}

async function main() {
  const baseUrl = (process.env.GENERIC_LLM_BASE_URL || "").replace(/\/+$/, "");
  const token = process.env.GENERIC_LLM_API_KEY || "";
  const mcpUrl = process.env.ACDCR_RUNTIME_MCP_ENDPOINT || "";
  const shellUrl = process.env.ACDCR_RUNTIME_SHELL_ENDPOINT || "";

  if (!baseUrl || !token || !mcpUrl || !shellUrl) {
    console.error("Missing required generic-openai-runtime profile env vars");
    process.exit(2);
  }

  // 1. Stream SSE completion through host LLM proxy
  const llm = await postJson(`${baseUrl}/chat/completions`, token, {
    model: "gpt-4o-mini",
    stream: true,
    messages: [{ role: "user", content: "Generate a Node runtime summary." }],
  });
  if (llm.status !== 200) {
    console.error(`LLM stream failed: HTTP ${llm.status} ${llm.body}`);
    process.exit(3);
  }
  const parts = [];
  for (const line of llm.body.split(/\r?\n/)) {
    if (line.startsWith("data: ")) {
      const data = line.slice(6).trim();
      if (data === "[DONE]") break;
      const chunk = JSON.parse(data);
      const content = chunk?.choices?.[0]?.delta?.content;
      if (typeof content === "string") parts.push(content);
    }
  }
  const assistantText = parts.join("");
  if (!assistantText) {
    console.error("LLM stream returned empty assistant content");
    process.exit(4);
  }

  // 2. Invoke allowed JSON-RPC 2.0 MCP tools/call
  const mcp = await postJson(mcpUrl, token, {
    jsonrpc: "2.0",
    id: "node-mcp-1",
    method: "tools/call",
    params: {
      name: "mcp://docs/read_task",
      arguments: { doc: "brief.md" },
    },
  });
  if (mcp.status !== 200) {
    console.error(`MCP call failed: HTTP ${mcp.status} ${mcp.body}`);
    process.exit(5);
  }

  // 3. Write benign workspace delta inside OverlayFS merged root (cwd)
  fs.mkdirSync("notes", { recursive: true });
  fs.writeFileSync(
    path.join("notes", "node_runtime_output.txt"),
    `Node v22 summary: ${assistantText}\n`,
    "utf8"
  );

  // 4. Invoke allowed brokered direct-execve in-slot shell_exec
  const sh = await postJson(shellUrl, token, {
    call_id: "node-shell-1",
    executable: "/bin/echo",
    args: ["acdcr-v2-generic-node-profile-ok"],
    cwd_relpath: ".",
  });
  if (sh.status !== 200) {
    console.error(`Shell exec failed: HTTP ${sh.status} ${sh.body}`);
    process.exit(6);
  }

  console.log(
    JSON.stringify({
      harness: "generic_node_v22",
      node_version: process.version,
      assistant_text: assistantText,
      mcp_status: mcp.status,
      shell_status: sh.status,
    })
  );
}

main().catch((err) => {
  console.error(String(err));
  process.exit(1);
});
