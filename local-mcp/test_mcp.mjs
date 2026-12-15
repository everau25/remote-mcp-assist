#!/usr/bin/env node
/**
 * Comprehensive integration & unit test suite for local-mcp v3.0 (zero dependencies).
 *
 * Uses an isolated temporary REMOTE_ASSIST_HOME and NEVER touches user home configs.
 *
 * Covers:
 * - MCP stdio JSON-RPC 2.0 (initialize remote-mcp-assist v3.0.0, notifications/initialized, ping, tools/list 17 tools)
 * - Zero-config startup without RELAY_ADMIN_TOKEN (must NOT exit(1)!)
 * - Pure 1-to-1 zero-code auto-matching preferring latest `online` session (ignoring `reconnecting`)
 * - All 12 core troubleshooting/file/transfer tools + audit log redaction + RELAY_PROXY (HTTP & HTTPS CONNECT)
 * - Unit tests for config-store.mjs, network-utils.mjs, ws-client.mjs (incl. Ping/Pong & fragmented text frames)
 * - Full LAN end-to-end lifecycle spawning real relay/relay_server.py:
 *   remote_assist_status -> remote_start_assist(mode="lan") -> agent WS connect ->
 *   remote_wait_for_connection -> remote_list_sessions -> remote_disconnect_session -> remote_stop_local_assist
 * - Cross-platform 127.0.0.1 web-console.mjs HTTP API + SSE live event stream + strict token isolation
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  clearRuntimeState,
  getAssistHome,
  getPaths,
  isPidAlive,
  loadConfig,
  loadRuntimeState,
  removeProfile,
  resolveActiveTarget,
  saveRuntimeState,
  setActiveProfile,
  upsertProfile,
} from "./config-store.mjs";
import { detectLanCandidates, findAvailablePort, isPrivateHost } from "./network-utils.mjs";
import { detectNode, detectPython, getLocalLanStatus, stopLocalLan } from "./runtime-manager.mjs";
import { startWebConsole } from "./web-console.mjs";
import { connectAdminWs, openRawWebSocket, waitForAgentConnection } from "./ws-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INDEX_PATH = path.join(__dirname, "index.mjs");
const TEST_TOKEN = "test-admin-token-0123456789abcdef-secret";
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function getLocalDateStr(d = new Date()) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function encodeServerWsFrame(opcode, payloadBuf, fin = true) {
  const data = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = data.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.from([(fin ? 0x80 : 0x00) | (opcode & 0x0f), len]);
  } else if (len <= 65535) {
    hdr = Buffer.allocUnsafe(4);
    hdr[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.allocUnsafe(10);
    hdr[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, data]);
}

function createMcpClient(envOverrides = {}) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.RELAY_URL;
  delete cleanEnv.RELAY_ADMIN_TOKEN;
  delete cleanEnv.RELAY_PROXY;
  delete cleanEnv.REMOTE_AUDIT_DIR;
  delete cleanEnv.REMOTE_DOWNLOADS_DIR;

  const child = spawn(process.execPath, [INDEX_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...cleanEnv,
      ...envOverrides,
    },
  });

  let stdoutBuf = "";
  const stderrChunks = [];
  const rawStdoutLines = [];
  const pending = new Map();
  let nextId = 1;
  const unqueuedResponses = [];

  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderrChunks.push(chunk);
  });

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
    let idx;
    while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, idx).replace(/\r$/, "");
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (!line) continue;
      rawStdoutLines.push(line);

      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch (err) {
        throw new Error(`Non-JSON line leaked to stdout: ${JSON.stringify(line)} (${err.message})`);
      }

      if (Object.prototype.hasOwnProperty.call(parsed, "id") && pending.has(parsed.id)) {
        const { resolve } = pending.get(parsed.id);
        pending.delete(parsed.id);
        resolve(parsed);
      } else {
        unqueuedResponses.push(parsed);
      }
    }
  });

  function sendRaw(str) {
    child.stdin.write(str);
  }

  function request(method, params, timeoutMs = 25_000) {
    const id = nextId++;
    const payload = { jsonrpc: "2.0", id, method };
    if (params !== undefined) payload.params = params;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(
          new Error(
            `Timed out waiting for response to ${method} (id=${id}). stderr:\n${stderrChunks.join("")}`
          )
        );
      }, timeoutMs);
      pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
      });
      sendRaw(`${JSON.stringify(payload)}\n`);
    });
  }

  function notify(method, params) {
    const payload = { jsonrpc: "2.0", method };
    if (params !== undefined) payload.params = params;
    sendRaw(`${JSON.stringify(payload)}\n`);
  }

  function waitNextUnqueued(timeoutMs = 5000) {
    if (unqueuedResponses.length > 0) {
      return Promise.resolve(unqueuedResponses.shift());
    }
    return new Promise((resolve, reject) => {
      const deadline = Date.now() + timeoutMs;
      const poll = () => {
        if (unqueuedResponses.length > 0) {
          resolve(unqueuedResponses.shift());
          return;
        }
        if (Date.now() > deadline) {
          reject(new Error("Timed out waiting for unqueued JSON-RPC response"));
          return;
        }
        setTimeout(poll, 20);
      };
      poll();
    });
  }

  async function close() {
    child.stdin.end();
    const exitCode = await new Promise((resolve) => {
      if (child.exitCode !== null) return resolve(child.exitCode);
      child.once("exit", (code) => resolve(code));
    });
    return {
      exitCode,
      stderr: stderrChunks.join(""),
      rawStdoutLines,
    };
  }

  return { child, request, notify, sendRaw, waitNextUnqueued, close };
}

function startMockRelay() {
  const remoteFiles = new Map();
  const state = {
    sessions: [
      {
        code: "482910",
        status: "online",
        hostname: "REMOTE-PC",
        os: "windows",
        arch: "AMD64",
        user: "zhangsan",
        cwd: "C:\\Users\\zhangsan",
        connected_at: "2026-12-14T14:50:00Z",
        last_seen: "2026-12-14T14:55:00Z",
      },
    ],
    lastInvokeBody: null,
    jobPolls: 0,
    uploadChunkLog: [],
    downloadChunkLog: [],
    corruptNextDownloadSha: false,
    remoteFiles,
  };

  const server = http.createServer((req, res) => {
    const auth = req.headers["authorization"];
    if (auth !== `Bearer ${TEST_TOKEN}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }

    if (req.method === "GET" && req.url === "/api/sessions") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ sessions: state.sessions }));
      return;
    }

    if (req.method === "DELETE" && req.url?.startsWith("/api/sessions/")) {
      const code = req.url.slice("/api/sessions/".length);
      const before = state.sessions.length;
      state.sessions = state.sessions.filter((s) => s.code !== code);
      if (state.sessions.length === before) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "session not found" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, code, disconnected: true }));
      return;
    }

    if (req.method === "POST" && req.url === "/api/invoke") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        state.lastInvokeBody = body;

        if (body.code === "000404") {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "session not found" }));
          return;
        }
        if (body.code === "000502") {
          res.writeHead(502, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "agent disconnected mid-task" }));
          return;
        }
        if (body.code === "000504") {
          res.writeHead(504, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "probe timed out" }));
          return;
        }
        if (body.code === "000500") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: false,
              error: `Permission denied (token=${TEST_TOKEN} Bearer abcdef123456)`,
            })
          );
          return;
        }

        if (body.code !== "482910" && body.code !== "739204") {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unknown code" }));
          return;
        }

        switch (body.tool) {
          case "system_info":
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  hostname: "REMOTE-PC",
                  os: "windows",
                  arch: "AMD64",
                  user: "zhangsan",
                  is_admin: true,
                  cwd: "C:\\Users\\zhangsan",
                  shell: "powershell",
                },
              })
            );
            return;

          case "quick_diagnose":
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  hostname: "REMOTE-PC",
                  os_version: "Windows 11 Pro 23H2",
                  user: "zhangsan",
                  is_admin: false,
                  uptime_sec: 86400,
                  cpu_load_pct: 18,
                  memory: { total_mb: 16384, free_mb: 8192, used_pct: 50 },
                  disks: [{ mount: "C:", total_gb: 512, free_gb: 120.5, free_pct: 23.5 }],
                  network: {
                    ips: ["192.168.1.42"],
                    dns: ["223.5.5.5"],
                    proxy_enabled: false,
                    proxy_server: "",
                    proxy_override: "",
                    env_proxy: "",
                    internet_ok: true,
                  },
                  recent_errors: [
                    {
                      time: "2026-12-14T18:00:00Z",
                      source: "Application",
                      id: 1000,
                      message: "Sample error event",
                    },
                  ],
                },
              })
            );
            return;

          case "run_command":
            if (body.args.command.includes("SLOW_JOB")) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(
                JSON.stringify({
                  ok: true,
                  data: {
                    status: "running",
                    job_id: "job-slow-001",
                    elapsed_sec: 5.1,
                    stdout_tail: "step 1/2 running...\n",
                    stderr_tail: "",
                  },
                })
              );
              return;
            }
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  status: "done",
                  job_id: "job-fast-001",
                  exit_code: 0,
                  stdout: `ran: ${body.args.command}\n`,
                  stderr: "",
                  timed_out: false,
                  elapsed_sec: 0.12,
                },
              })
            );
            return;

          case "job_status":
            state.jobPolls += 1;
            res.writeHead(200, { "Content-Type": "application/json" });
            if (state.jobPolls === 1) {
              res.end(
                JSON.stringify({
                  ok: true,
                  data: {
                    status: "running",
                    job_id: body.args.job_id,
                    elapsed_sec: 10.4,
                    stdout_tail: "step 2/2 running...\n",
                    stderr_tail: "",
                  },
                })
              );
            } else {
              res.end(
                JSON.stringify({
                  ok: true,
                  data: {
                    status: "done",
                    job_id: body.args.job_id,
                    exit_code: 0,
                    timed_out: false,
                    elapsed_sec: 15.2,
                    stdout_tail: "step 2/2 complete!\n",
                    stderr_tail: "",
                  },
                })
              );
            }
            return;

          case "job_cancel":
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  job_id: body.args.job_id,
                  cancelled: true,
                  status: "cancelled",
                },
              })
            );
            return;

          case "read_file":
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  content: "hello remote world\n你好世界",
                  truncated: false,
                  size: 31,
                },
              })
            );
            return;

          case "write_file":
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  bytes_written: Buffer.byteLength(body.args.content, "utf8"),
                  path: body.args.path,
                },
              })
            );
            return;

          case "edit_file":
            if (body.args.old_text === "NOT_FOUND") {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "old_text not found (0 matches)" }));
              return;
            }
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  path: body.args.path,
                  backup_path: body.args.backup ? `${body.args.path}.bak` : null,
                  replacements: body.args.replace_all ? 2 : 1,
                  bytes_written: 128,
                },
              })
            );
            return;

          case "file_write_chunk": {
            const p = body.args.path;
            const offset = body.args.offset;
            const chunkBuf = Buffer.from(body.args.data_b64 || "", "base64");
            state.uploadChunkLog.push({
              path: p,
              offset,
              len: chunkBuf.length,
              truncate: Boolean(body.args.truncate),
              final: Boolean(body.args.final),
              hasExpectedSha: Boolean(body.args.expected_sha256),
            });

            let cur = body.args.truncate || !remoteFiles.has(p) ? Buffer.alloc(0) : remoteFiles.get(p);
            const end = offset + chunkBuf.length;
            if (end > cur.length) {
              const grown = Buffer.alloc(end);
              cur.copy(grown);
              cur = grown;
            }
            chunkBuf.copy(cur, offset);
            remoteFiles.set(p, cur);

            const respData = {
              path: p,
              offset,
              bytes_written: chunkBuf.length,
              size: cur.length,
            };
            if (body.args.final) {
              const sha = crypto.createHash("sha256").update(cur).digest("hex");
              if (body.args.expected_sha256 && body.args.expected_sha256.toLowerCase() !== sha) {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ ok: false, error: "SHA-256 mismatch on probe" }));
                return;
              }
              respData.sha256 = sha;
            }
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, data: respData }));
            return;
          }

          case "file_read_chunk": {
            const p = body.args.path;
            if (!remoteFiles.has(p)) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: `File not found: ${p}` }));
              return;
            }
            const full = remoteFiles.get(p);
            const offset = body.args.offset || 0;
            const length = Math.min(1048576, body.args.length || 1048576);
            const slice = full.subarray(offset, Math.min(full.length, offset + length));
            const eof = offset + slice.length >= full.length;
            state.downloadChunkLog.push({ path: p, offset, len: slice.length, eof });

            const respData = {
              path: p,
              offset,
              bytes_read: slice.length,
              total_size: full.length,
              data_b64: slice.toString("base64"),
              eof,
            };
            if (eof) {
              respData.sha256 = state.corruptNextDownloadSha
                ? "0".repeat(64)
                : crypto.createHash("sha256").update(full).digest("hex");
              state.corruptNextDownloadSha = false;
            }
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, data: respData }));
            return;
          }

          case "list_dir":
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                ok: true,
                data: {
                  entries: [
                    { name: "Documents", is_dir: true, size: 0 },
                    { name: "report.txt", is_dir: false, size: 1234 },
                  ],
                },
              })
            );
            return;

          default:
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: `unexpected tool ${body.tool}` }));
        }
      });
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        server,
        url: `http://127.0.0.1:${addr.port}`,
        state,
        close: () =>
          new Promise((r) => {
            server.close(r);
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

function startMockHttpForwardProxy(targetOrigin) {
  let proxiedCount = 0;
  const server = http.createServer((req, res) => {
    proxiedCount += 1;
    const forwardUrl = new URL(req.url);
    assert.equal(forwardUrl.origin, targetOrigin);

    const proxyReq = http.request(
      {
        hostname: forwardUrl.hostname,
        port: forwardUrl.port,
        path: `${forwardUrl.pathname}${forwardUrl.search}`,
        method: req.method,
        headers: req.headers,
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );
    req.pipe(proxyReq);
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        getProxiedCount: () => proxiedCount,
        close: () =>
          new Promise((r) => {
            server.close(r);
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

function startMockConnectInspectorProxy() {
  let sawConnectHeader = "";
  let sawTlsClientHello = false;

  const server = net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    let tunneled = false;

    socket.on("data", (chunk) => {
      if (!tunneled) {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx !== -1) {
          sawConnectHeader = buf.subarray(0, idx).toString("latin1");
          tunneled = true;
          socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        }
      } else {
        if (chunk.length >= 2 && chunk[0] === 0x16 && chunk[1] === 0x03) {
          sawTlsClientHello = true;
        }
        socket.destroy();
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        getInfo: () => ({ sawConnectHeader, sawTlsClientHello }),
        close: () =>
          new Promise((r) => {
            server.close(r);
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

function startMockAdminWsServer({ initialSessions = [], sendFragmented = false } = {}) {
  let sawPong = false;
  const sockets = new Set();

  const server = http.createServer((_req, res) => {
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    if (req.url !== "/ws/admin" || req.headers["authorization"] !== `Bearer ${TEST_TOKEN}`) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
      socket.destroy();
      return;
    }

    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));

    // Read incoming client masked frames to detect PONG
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 6) {
        const op = buf[0] & 0x0f;
        const len = buf[1] & 0x7f;
        if (len >= 126 || buf.length < 6 + len) break;
        if (op === 0xa) {
          sawPong = true;
        }
        buf = buf.subarray(6 + len);
      }
    });

    const snapJson = JSON.stringify({
      type: "snapshot",
      sessions: initialSessions,
      pending_invites: 0,
      server_time: new Date().toISOString(),
    });

    if (sendFragmented) {
      const snapBytes = Buffer.from(snapJson, "utf8");
      const mid = Math.floor(snapBytes.length / 2);
      // Fragment 1 (fin=false), interleaved PING, Fragment 2 (continuation fin=true)
      socket.write(encodeServerWsFrame(0x1, snapBytes.subarray(0, mid), false));
      socket.write(encodeServerWsFrame(0x9, Buffer.from("ping-check"), true));
      socket.write(encodeServerWsFrame(0x0, snapBytes.subarray(mid), true));
    } else {
      socket.write(encodeServerWsFrame(0x1, Buffer.from(snapJson, "utf8"), true));
    }
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        broadcast(obj) {
          const frame = encodeServerWsFrame(0x1, Buffer.from(JSON.stringify(obj), "utf8"), true);
          for (const s of sockets) {
            if (!s.destroyed) s.write(frame);
          }
        },
        sawPong: () => sawPong,
        close: () =>
          new Promise((r) => {
            for (const s of sockets) s.destroy();
            server.close(r);
          }),
      });
    });
  });
}

async function httpJson(url, method = "GET", body = undefined) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;
    const headers = { Accept: "application/json" };
    if (payload) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(payload.length);
    }
    const req = http.request(
      {
        method,
        hostname: parsed.hostname,
        port: Number(parsed.port),
        path: `${parsed.pathname}${parsed.search}`,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-JSON
          }
          resolve({ status: res.statusCode, text, json, headers: res.headers });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function readFirstSseEvent(sseUrl, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(sseUrl);
    let settled = false;
    let buf = "";

    const req = http.get(
      {
        hostname: parsed.hostname,
        port: Number(parsed.port),
        path: `${parsed.pathname}${parsed.search}`,
        headers: { Accept: "text/event-stream" },
      },
      (res) => {
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          buf += chunk;
          const sep = buf.indexOf("\n\n");
          if (sep !== -1 && !settled) {
            settled = true;
            clearTimeout(timer);
            const block = buf.slice(0, sep);
            req.destroy();
            resolve({ status: res.statusCode, block });
          }
        });
      }
    );

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        req.destroy();
        reject(new Error("Timed out waiting for SSE event"));
      }
    }, timeoutMs);

    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
  });
}

async function runTests() {
  const relay = await startMockRelay();
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "remote-mcp-v30-"));
  const tmpAssistHome = path.join(tmpRoot, "assist-home");
  const tmpAuditDir = path.join(tmpRoot, "logs");
  const tmpDownloadsDir = path.join(tmpRoot, "downloads");
  const tmpFixturesDir = path.join(tmpRoot, "fixtures");
  fs.mkdirSync(tmpFixturesDir, { recursive: true });

  const prevAssistHome = process.env.REMOTE_ASSIST_HOME;
  const prevRelayUrl = process.env.RELAY_URL;
  const prevRelayToken = process.env.RELAY_ADMIN_TOKEN;
  const prevRelayProxy = process.env.RELAY_PROXY;
  process.env.REMOTE_ASSIST_HOME = tmpAssistHome;
  delete process.env.RELAY_URL;
  delete process.env.RELAY_ADMIN_TOKEN;
  delete process.env.RELAY_PROXY;

  let passed = 0;

  function pass(name) {
    passed += 1;
    console.log(`  [PASS] ${name}`);
  }

  try {
    console.log("Running local-mcp v3.0 full test suite...");

    // =========================================================================
    // PART A: v2.1 Core Compatibility + 17-Tool MCP Protocol Suite
    // =========================================================================
    const client = createMcpClient({
      REMOTE_ASSIST_HOME: tmpAssistHome,
      RELAY_URL: relay.url,
      RELAY_ADMIN_TOKEN: TEST_TOKEN,
      RELAY_PROXY: "",
      REMOTE_AUDIT_DIR: tmpAuditDir,
      REMOTE_DOWNLOADS_DIR: tmpDownloadsDir,
    });

    // 1. initialize
    const initRes = await client.request("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "test-client", version: "0.3" },
    });
    assert.equal(initRes.jsonrpc, "2.0");
    assert.equal(initRes.result.protocolVersion, "2025-03-26");
    assert.deepEqual(initRes.result.serverInfo, { name: "remote-mcp-assist", version: "3.0.0" });
    assert.deepEqual(initRes.result.capabilities, { tools: {} });
    pass("initialize echoes protocolVersion and reports remote-mcp-assist v3.0.0");

    // 2. notifications/initialized + ping
    client.notify("notifications/initialized");
    const pingRes = await client.request("ping");
    assert.deepEqual(pingRes.result, {});
    pass("notifications/initialized (silent) + ping");

    // 3. tools/list — 17 tools, code optional on all session tools
    const listRes = await client.request("tools/list");
    const toolNames = listRes.result.tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      "remote_assist_status",
      "remote_disconnect_session",
      "remote_download_file",
      "remote_edit_file",
      "remote_job_cancel",
      "remote_job_status",
      "remote_list_dir",
      "remote_list_sessions",
      "remote_quick_diagnose",
      "remote_read_file",
      "remote_run_command",
      "remote_start_assist",
      "remote_stop_local_assist",
      "remote_system_info",
      "remote_upload_file",
      "remote_wait_for_connection",
      "remote_write_file",
    ]);
    for (const t of listRes.result.tools) {
      assert.equal(t.inputSchema.type, "object");
      const req = t.inputSchema.required || [];
      assert.ok(!req.includes("code"), `Expected 'code' to be optional on ${t.name}`);
    }
    pass("tools/list exposes all 17 v3.0 tools with optional 'code'");

    // 4. remote_list_sessions
    const sessRes = await client.request("tools/call", {
      name: "remote_list_sessions",
      arguments: {},
    });
    assert.ok(!sessRes.result.isError);
    const sessText = sessRes.result.content[0].text;
    assert.match(sessText, /482910/);
    assert.match(sessText, /status=online/);
    assert.match(sessText, /REMOTE-PC/);
    pass("remote_list_sessions displays status, host metadata, and last_seen");

    // 5. remote_system_info (includes is_admin)
    const sysRes = await client.request("tools/call", {
      name: "remote_system_info",
      arguments: {},
    });
    assert.ok(!sysRes.result.isError);
    const sysJson = JSON.parse(sysRes.result.content[0].text);
    assert.equal(sysJson.is_admin, true);
    assert.equal(sysJson.shell, "powershell");
    pass("remote_system_info auto-selects latest online session and returns is_admin");

    // 6. remote_quick_diagnose (event_count clamping 1..30)
    const diagRes = await client.request("tools/call", {
      name: "remote_quick_diagnose",
      arguments: { event_count: 99 },
    });
    assert.ok(!diagRes.result.isError);
    assert.equal(relay.state.lastInvokeBody.tool, "quick_diagnose");
    assert.equal(relay.state.lastInvokeBody.args.event_count, 30);
    const diagJson = JSON.parse(diagRes.result.content[0].text);
    assert.equal(diagJson.is_admin, false);
    assert.equal(diagJson.memory.total_mb, 16384);
    assert.equal(diagJson.disks[0].mount, "C:");
    assert.equal(diagJson.network.internet_ok, true);
    assert.equal(diagJson.recent_errors.length, 1);
    pass("remote_quick_diagnose returns full snapshot and clamps event_count <= 30");

    // 7. remote_edit_file
    const editRes = await client.request("tools/call", {
      name: "remote_edit_file",
      arguments: {
        path: "C:\\app\\config.ini",
        old_text: "port=8080",
        new_text: "port=9090",
      },
    });
    assert.ok(!editRes.result.isError);
    assert.equal(relay.state.lastInvokeBody.tool, "edit_file");
    assert.equal(relay.state.lastInvokeBody.args.backup, true);
    assert.equal(relay.state.lastInvokeBody.args.replace_all, false);
    assert.match(editRes.result.content[0].text, /backup_path: C:\\app\\config\.ini\.bak/);
    assert.match(editRes.result.content[0].text, /replacements: 1/);

    const editDelRes = await client.request("tools/call", {
      name: "remote_edit_file",
      arguments: {
        path: "C:\\app\\config.ini",
        old_text: "debug=1\n",
        new_text: "",
        replace_all: true,
        backup: false,
      },
    });
    assert.ok(!editDelRes.result.isError);
    assert.equal(relay.state.lastInvokeBody.args.replace_all, true);
    assert.equal(relay.state.lastInvokeBody.args.backup, false);
    assert.match(editDelRes.result.content[0].text, /replacements: 2/);

    const editMissRes = await client.request("tools/call", {
      name: "remote_edit_file",
      arguments: {
        path: "C:\\app\\config.ini",
        old_text: "NOT_FOUND",
        new_text: "x",
      },
    });
    assert.equal(editMissRes.result.isError, true);
    assert.match(editMissRes.result.content[0].text, /0 matches/);

    const editBadArg = await client.request("tools/call", {
      name: "remote_edit_file",
      arguments: { path: "C:\\app\\config.ini", old_text: "", new_text: "x" },
    });
    assert.equal(editBadArg.result.isError, true);
    assert.match(editBadArg.result.content[0].text, /Invalid argument 'old_text'/);
    pass("remote_edit_file supports exact replace, .bak default, empty new_text, and error checks");

    // 8. remote_upload_file + remote_download_file (2.5 MiB 3 chunks + SHA-256 + 0-byte + guards)
    const binSize = Math.floor(2.5 * 1024 * 1024);
    const randomBuf = crypto.randomBytes(binSize);
    const expectedSha = crypto.createHash("sha256").update(randomBuf).digest("hex");
    const srcBinPath = path.join(tmpFixturesDir, "payload_2.5mb.bin");
    fs.writeFileSync(srcBinPath, randomBuf);

    const upRes = await client.request("tools/call", {
      name: "remote_upload_file",
      arguments: {
        local_path: srcBinPath,
        remote_path: "C:\\Temp\\payload_2.5mb.bin",
      },
    });
    assert.ok(!upRes.result.isError, `Upload failed: ${upRes.result.content[0].text}`);
    assert.match(upRes.result.content[0].text, /chunks: 3/);
    assert.match(upRes.result.content[0].text, new RegExp(`sha256: ${expectedSha}`));
    assert.equal(relay.state.uploadChunkLog.length, 3);
    assert.equal(relay.state.uploadChunkLog[0].truncate, true);
    assert.equal(relay.state.uploadChunkLog[0].final, false);
    assert.equal(relay.state.uploadChunkLog[2].final, true);
    assert.equal(relay.state.uploadChunkLog[2].hasExpectedSha, true);
    assert.equal(
      Buffer.compare(relay.state.remoteFiles.get("C:\\Temp\\payload_2.5mb.bin"), randomBuf),
      0
    );

    const downRes = await client.request("tools/call", {
      name: "remote_download_file",
      arguments: { remote_path: "C:\\Temp\\payload_2.5mb.bin" },
    });
    assert.ok(!downRes.result.isError, `Download failed: ${downRes.result.content[0].text}`);
    assert.match(downRes.result.content[0].text, /chunks: 3/);
    assert.match(downRes.result.content[0].text, new RegExp(`sha256: ${expectedSha}`));
    const defaultDownloaded = path.join(tmpDownloadsDir, "payload_2.5mb.bin");
    assert.ok(fs.existsSync(defaultDownloaded));
    assert.equal(Buffer.compare(fs.readFileSync(defaultDownloaded), randomBuf), 0);
    assert.equal(
      fs.readdirSync(tmpDownloadsDir).filter((f) => f.includes(".part.")).length,
      0
    );

    const emptySrc = path.join(tmpFixturesDir, "empty.bin");
    fs.writeFileSync(emptySrc, Buffer.alloc(0));
    const upEmpty = await client.request("tools/call", {
      name: "remote_upload_file",
      arguments: { local_path: emptySrc, remote_path: "C:\\Temp\\empty.bin" },
    });
    assert.ok(!upEmpty.result.isError);
    assert.match(upEmpty.result.content[0].text, /bytes: 0/);
    const downEmpty = await client.request("tools/call", {
      name: "remote_download_file",
      arguments: { remote_path: "C:\\Temp\\empty.bin" },
    });
    assert.ok(!downEmpty.result.isError);
    assert.equal(fs.statSync(path.join(tmpDownloadsDir, "empty.bin")).size, 0);

    relay.state.corruptNextDownloadSha = true;
    const corruptTarget = path.join(tmpDownloadsDir, "should_not_exist.bin");
    const badShaDown = await client.request("tools/call", {
      name: "remote_download_file",
      arguments: { remote_path: "C:\\Temp\\payload_2.5mb.bin", local_path: corruptTarget },
    });
    assert.equal(badShaDown.result.isError, true);
    assert.match(badShaDown.result.content[0].text, /SHA-256 verification failed/);
    assert.ok(!fs.existsSync(corruptTarget));
    assert.equal(
      fs.readdirSync(tmpDownloadsDir).filter((f) => f.includes(".part.")).length,
      0
    );

    const oversizedPath = path.join(tmpFixturesDir, "oversized.bin");
    const bigFd = fs.openSync(oversizedPath, "w");
    fs.ftruncateSync(bigFd, 20 * 1024 * 1024 + 1);
    fs.closeSync(bigFd);
    const overRes = await client.request("tools/call", {
      name: "remote_upload_file",
      arguments: { local_path: oversizedPath, remote_path: "C:\\Temp\\oversized.bin" },
    });
    assert.equal(overRes.result.isError, true);
    assert.match(overRes.result.content[0].text, /20 MiB/);
    pass("chunked binary upload/download (2.5 MiB 3 chunks, 0-byte, SHA-256 check, .part cleanup, >20 MiB guard) pass");

    // 9. remote_run_command fast sync path + wait_sec/max_duration_sec clamping
    const fastRes = await client.request("tools/call", {
      name: "remote_run_command",
      arguments: {
        command: `echo hello ${TEST_TOKEN}`,
        cwd: "C:\\Temp",
        wait_sec: 120,
        max_duration_sec: 99999,
      },
    });
    assert.ok(!fastRes.result.isError);
    assert.equal(relay.state.lastInvokeBody.tool, "run_command");
    assert.equal(relay.state.lastInvokeBody.args.wait_sec, 55);
    assert.equal(relay.state.lastInvokeBody.args.max_duration_sec, 7200);
    assert.ok(relay.state.lastInvokeBody.timeout_sec <= 75);
    assert.match(fastRes.result.content[0].text, /status: done/);
    pass("remote_run_command fast path works and clamps wait_sec<=55 & max_duration_sec<=7200");

    // 10. remote_run_command slow async path -> remote_job_status -> remote_job_cancel
    const slowRes = await client.request("tools/call", {
      name: "remote_run_command",
      arguments: { command: "SLOW_JOB npm install", wait_sec: 5 },
    });
    assert.ok(!slowRes.result.isError);
    assert.match(slowRes.result.content[0].text, /status: running/);
    assert.match(slowRes.result.content[0].text, /job_id: job-slow-001/);

    const poll1 = await client.request("tools/call", {
      name: "remote_job_status",
      arguments: { job_id: "job-slow-001", tail_bytes: 32768 },
    });
    assert.ok(!poll1.result.isError);
    assert.match(poll1.result.content[0].text, /status: running/);

    const poll2 = await client.request("tools/call", {
      name: "remote_job_status",
      arguments: { job_id: "job-slow-001" },
    });
    assert.ok(!poll2.result.isError);
    assert.match(poll2.result.content[0].text, /status: done/);

    const cancelRes = await client.request("tools/call", {
      name: "remote_job_cancel",
      arguments: { job_id: "job-slow-001" },
    });
    assert.ok(!cancelRes.result.isError);
    assert.match(cancelRes.result.content[0].text, /status: cancelled/);
    pass("async command lifecycle (running -> job_status polling -> done + job_cancel) works");

    // 11. remote_read_file, remote_write_file, remote_list_dir
    const readRes = await client.request("tools/call", {
      name: "remote_read_file",
      arguments: { path: "C:\\Users\\zhangsan\\note.txt", max_bytes: 4096 },
    });
    assert.ok(!readRes.result.isError);
    assert.match(readRes.result.content[0].text, /你好世界/);

    const writeRes = await client.request("tools/call", {
      name: "remote_write_file",
      arguments: { path: "C:\\Temp\\out.txt", content: "" },
    });
    assert.ok(!writeRes.result.isError);
    assert.match(writeRes.result.content[0].text, /Wrote 0 bytes/);

    const dirRes = await client.request("tools/call", {
      name: "remote_list_dir",
      arguments: { path: "C:\\Users\\zhangsan" },
    });
    assert.ok(!dirRes.result.isError);
    assert.match(dirRes.result.content[0].text, /\[DIR\].*Documents/);
    pass("remote_read_file, remote_write_file (incl empty), and remote_list_dir pass");

    // 12. Pure 1-to-1 online session selection
    const origSessions = relay.state.sessions;
    relay.state.sessions = [
      origSessions[0],
      {
        code: "739204",
        status: "reconnecting",
        hostname: "FLAKY-PC",
        os: "windows",
        arch: "AMD64",
        user: "lisi",
        cwd: "C:\\Users\\lisi",
        connected_at: "2026-12-14T16:00:00Z",
      },
    ];
    const pickOnlineRes = await client.request("tools/call", {
      name: "remote_run_command",
      arguments: { command: "echo pick-online-only" },
    });
    assert.ok(!pickOnlineRes.result.isError);
    assert.equal(relay.state.lastInvokeBody.code, "482910");

    relay.state.sessions = [relay.state.sessions[1]];
    const onlyReconnRes = await client.request("tools/call", {
      name: "remote_system_info",
      arguments: {},
    });
    assert.equal(onlyReconnRes.result.isError, true);
    assert.match(onlyReconnRes.result.content[0].text, /reconnecting/);

    relay.state.sessions = [];
    const zeroRes = await client.request("tools/call", {
      name: "remote_system_info",
      arguments: {},
    });
    assert.equal(zeroRes.result.isError, true);
    assert.match(zeroRes.result.content[0].text, /remote_start_assist/);
    assert.doesNotMatch(zeroRes.result.content[0].text, /\u540c\u4e8b|\u5de5\u7a0b\u5e08/);
    relay.state.sessions = origSessions;
    pass("pure 1-to-1 auto-pick selects latest online session and handles reconnecting/0 sessions");

    // 13. Error handling (404, 502, 504, probe errors, -32602/-32601/-32700)
    const err404 = await client.request("tools/call", {
      name: "remote_system_info",
      arguments: { code: "000404" },
    });
    assert.equal(err404.result.isError, true);
    assert.match(err404.result.content[0].text, /404/);

    const err502 = await client.request("tools/call", {
      name: "remote_system_info",
      arguments: { code: "000502" },
    });
    assert.equal(err502.result.isError, true);
    assert.match(err502.result.content[0].text, /502/);

    const err504 = await client.request("tools/call", {
      name: "remote_run_command",
      arguments: { code: "000504", command: "sleep 99" },
    });
    assert.equal(err504.result.isError, true);
    assert.match(err504.result.content[0].text, /504/);

    const probeErr = await client.request("tools/call", {
      name: "remote_read_file",
      arguments: { code: "000500", path: "C:\\secret" },
    });
    assert.equal(probeErr.result.isError, true);
    assert.match(probeErr.result.content[0].text, /Permission denied/);

    const unknownTool = await client.request("tools/call", {
      name: "nonexistent_tool",
      arguments: {},
    });
    assert.equal(unknownTool.error.code, -32602);

    const unknownMethod = await client.request("nonexistent/method");
    assert.equal(unknownMethod.error.code, -32601);

    client.sendRaw("{not-valid-json\n");
    const parseErr = await client.waitNextUnqueued();
    assert.equal(parseErr.error.code, -32700);
    pass("error handling covers 404, 502, 504, probe errors, -32602/-32601/-32700");

    const closeInfo = await client.close();
    assert.equal(closeInfo.exitCode, 0);
    assert.ok(closeInfo.stderr.includes("[remote-mcp-assist] Started v3.0.0"));
    pass("clean shutdown with exit code 0 and zero stdout log leakage");

    // 14. Audit log verification
    const auditFile = path.join(tmpAuditDir, `audit-${getLocalDateStr()}.jsonl`);
    assert.ok(fs.existsSync(auditFile), `Expected audit log at ${auditFile}`);
    const auditRaw = fs.readFileSync(auditFile, "utf8");
    assert.ok(!auditRaw.includes(TEST_TOKEN), "SECURITY VIOLATION: admin token leaked into audit log!");
    assert.ok(!auditRaw.includes("Bearer abcdef123456"), "SECURITY VIOLATION: Bearer token leaked into audit log!");
    assert.ok(auditRaw.includes("[REDACTED]"), "Expected redacted marker in audit log");
    const auditRawLines = auditRaw.trim().split(/\r?\n/);
    for (const line of auditRawLines) {
      assert.ok(line.length < 1024, `Audit line bloated (${line.length} chars)`);
    }
    const auditEntries = auditRawLines.map((l) => JSON.parse(l));
    assert.ok(auditEntries.some((e) => e.tool === "remote_quick_diagnose" && e.ok));
    assert.ok(auditEntries.some((e) => e.tool === "remote_edit_file" && e.ok));
    assert.ok(auditEntries.some((e) => e.tool === "remote_upload_file" && e.ok));
    assert.ok(auditEntries.some((e) => e.tool === "remote_download_file" && e.ok));
    pass("daily JSONL audit log covers all tools with zero secret leaks and zero base64 bloat");

    // 15. 401 unauthorized + v3.0 zero-config startup without RELAY_ADMIN_TOKEN
    const badAuthClient = createMcpClient({
      REMOTE_ASSIST_HOME: tmpAssistHome,
      RELAY_URL: relay.url,
      RELAY_ADMIN_TOKEN: "wrong-token-value-1234",
      RELAY_PROXY: "",
      REMOTE_AUDIT_DIR: tmpAuditDir,
    });
    const unauthRes = await badAuthClient.request("tools/call", {
      name: "remote_list_sessions",
      arguments: {},
    });
    assert.equal(unauthRes.result.isError, true);
    assert.match(unauthRes.result.content[0].text, /401/);
    await badAuthClient.close();

    const zeroConfigClient = createMcpClient({
      REMOTE_ASSIST_HOME: tmpAssistHome,
    });
    const zcInit = await zeroConfigClient.request("initialize", { protocolVersion: "2025-03-26" });
    assert.equal(zcInit.result.serverInfo.name, "remote-mcp-assist");
    const zcStatus = await zeroConfigClient.request("tools/call", {
      name: "remote_assist_status",
      arguments: {},
    });
    assert.ok(!zcStatus.result.isError);
    const zcStatusJson = JSON.parse(zcStatus.result.content[0].text);
    assert.equal(zcStatusJson.active_profile, "lan");
    assert.equal(zcStatusJson.local_lan_relay.running, false);
    const zcListErr = await zeroConfigClient.request("tools/call", {
      name: "remote_list_sessions",
      arguments: {},
    });
    assert.equal(zcListErr.result.isError, true);
    assert.match(zcListErr.result.content[0].text, /remote_start_assist/);
    const zcClose = await zeroConfigClient.close();
    assert.equal(zcClose.exitCode, 0);
    pass("401 unauthorized and v3.0 zero-config startup (no RELAY_ADMIN_TOKEN) pass");

    // 16. RELAY_PROXY forward HTTP & HTTPS CONNECT tunnel
    const fwdProxy = await startMockHttpForwardProxy(relay.url);
    try {
      const proxiedClient = createMcpClient({
        REMOTE_ASSIST_HOME: tmpAssistHome,
        RELAY_URL: relay.url,
        RELAY_ADMIN_TOKEN: TEST_TOKEN,
        RELAY_PROXY: fwdProxy.url,
        REMOTE_AUDIT_DIR: tmpAuditDir,
      });
      const res = await proxiedClient.request("tools/call", {
        name: "remote_list_sessions",
        arguments: {},
      });
      assert.ok(!res.result.isError);
      assert.equal(fwdProxy.getProxiedCount(), 1);
      await proxiedClient.close();
    } finally {
      await fwdProxy.close();
    }

    const connectProxy = await startMockConnectInspectorProxy();
    try {
      const httpsProxyClient = createMcpClient({
        REMOTE_ASSIST_HOME: tmpAssistHome,
        RELAY_URL: "https://example-relay.invalid:9443",
        RELAY_ADMIN_TOKEN: TEST_TOKEN,
        RELAY_PROXY: connectProxy.url,
        REMOTE_AUDIT_DIR: tmpAuditDir,
      });
      const res = await httpsProxyClient.request("tools/call", {
        name: "remote_list_sessions",
        arguments: {},
      });
      assert.equal(res.result.isError, true);
      const info = connectProxy.getInfo();
      assert.match(info.sawConnectHeader, /^CONNECT example-relay\.invalid:9443 HTTP\/1\.1/);
      assert.equal(info.sawTlsClientHello, true);
      await httpsProxyClient.close();
    } finally {
      await connectProxy.close();
    }
    pass("RELAY_PROXY forward HTTP and HTTPS CONNECT + TLS ClientHello pass");

    // =========================================================================
    // PART B: Unit Tests for config-store.mjs & network-utils.mjs
    // =========================================================================
    assert.equal(getAssistHome(), path.resolve(tmpAssistHome));
    assert.equal(getPaths().configPath, path.join(path.resolve(tmpAssistHome), "config.json"));
    const defCfg = loadConfig();
    assert.equal(defCfg.version, 3);
    assert.equal(defCfg.active_profile, "lan");
    assert.equal(defCfg.profiles.lan.mode, "lan");
    assert.equal(defCfg.profiles.lan.port, 19443);

    // Validation checks
    assert.throws(() => upsertProfile("bad-url", { mode: "server", relay_url: "ftp://x", admin_token: "0123456789abcdef" }));
    assert.throws(() => upsertProfile("short-tok", { mode: "server", relay_url: "https://example.com", admin_token: "short" }));
    assert.throws(() => removeProfile("lan"));

    // Domain HTTPS + Pure-IP HTTP profiles
    upsertProfile(
      "vps-domain",
      { mode: "server", relay_url: "https://assist.example.test/", admin_token: "domain-secret-token-1234567890" },
      { activate: true }
    );
    upsertProfile("vps-ip", {
      mode: "server",
      relay_url: "http://203.0.113.10:19443",
      admin_token: "ip-secret-token-1234567890abcdef",
    });

    const targetDomain = resolveActiveTarget();
    assert.equal(targetDomain.source, "config");
    assert.equal(targetDomain.mode, "server");
    assert.equal(targetDomain.profileName, "vps-domain");
    assert.equal(targetDomain.relayUrl, "https://assist.example.test");

    const targetOverrideIp = resolveActiveTarget({ profile: "vps-ip" });
    assert.equal(targetOverrideIp.source, "override_profile");
    assert.equal(targetOverrideIp.relayUrl, "http://203.0.113.10:19443");

    const targetOverrideLan = resolveActiveTarget({ mode: "lan" });
    assert.equal(targetOverrideLan.mode, "lan");
    assert.equal(targetOverrideLan.runtimeAlive, false);

    // Env override priority over config
    process.env.RELAY_URL = "http://198.51.100.5:19443";
    process.env.RELAY_ADMIN_TOKEN = "env-override-token-1234567890";
    const targetEnv = resolveActiveTarget();
    assert.equal(targetEnv.source, "env");
    assert.equal(targetEnv.relayUrl, "http://198.51.100.5:19443");
    const targetEnvBypassed = resolveActiveTarget({ profile: "vps-ip" });
    assert.equal(targetEnvBypassed.source, "override_profile");
    assert.equal(targetEnvBypassed.profileName, "vps-ip");
    delete process.env.RELAY_URL;
    delete process.env.RELAY_ADMIN_TOKEN;

    // Removing active profile resets active_profile to "lan"
    const afterRemove = removeProfile("vps-domain");
    assert.equal(afterRemove.active_profile, "lan");
    setActiveProfile("vps-ip");
    assert.equal(loadConfig().active_profile, "vps-ip");
    removeProfile("vps-ip");
    assert.equal(loadConfig().active_profile, "lan");

    saveRuntimeState({ mode: "lan", pid: 99999999, localUrl: "http://127.0.0.1:19443" });
    assert.equal(loadRuntimeState().pid, 99999999);
    clearRuntimeState();
    assert.equal(loadRuntimeState(), null);
    pass("config-store.mjs CRUD, validation, pure-IP/HTTPS profiles, and target priority pass");

    // network-utils.mjs
    assert.equal(isPrivateHost("localhost"), true);
    assert.equal(isPrivateHost("myhost.local"), true);
    assert.equal(isPrivateHost("127.0.0.1"), true);
    assert.equal(isPrivateHost("10.0.0.5"), true);
    assert.equal(isPrivateHost("172.16.0.1"), true);
    assert.equal(isPrivateHost("172.31.255.254"), true);
    assert.equal(isPrivateHost("172.32.0.1"), false);
    assert.equal(isPrivateHost("192.168.1.10"), true);
    assert.equal(isPrivateHost("169.254.1.1"), true);
    assert.equal(isPrivateHost("100.64.0.1"), true); // Tailscale CGNAT start
    assert.equal(isPrivateHost("100.127.255.254"), true); // Tailscale CGNAT end
    assert.equal(isPrivateHost("100.128.0.1"), false);
    assert.equal(isPrivateHost("8.8.8.8"), false);
    assert.equal(isPrivateHost("assist.example.test"), false);

    const lanInfo = await detectLanCandidates();
    assert.ok(Array.isArray(lanInfo.candidates));
    for (const c of lanInfo.candidates) {
      assert.ok(typeof c.ip === "string" && c.ip.length > 0);
      assert.ok(["lan", "vpn", "virtual"].includes(c.category));
      assert.ok(typeof c.label === "string" && c.label.length > 0);
    }

    // findAvailablePort fallback when preferred port is occupied
    const blocker = net.createServer();
    const blockedPort = await new Promise((resolve) => {
      blocker.listen(0, "127.0.0.1", () => resolve(blocker.address().port));
    });
    try {
      const fallbackPort = await findAvailablePort("127.0.0.1", blockedPort);
      assert.notEqual(fallbackPort, blockedPort);
      assert.ok(fallbackPort > 0 && fallbackPort <= 65535);
    } finally {
      await new Promise((r) => blocker.close(r));
    }
    const freePort = await findAvailablePort("127.0.0.1", blockedPort);
    assert.equal(freePort, blockedPort);
    pass("network-utils.mjs isPrivateHost, detectLanCandidates, and findAvailablePort pass");

    // =========================================================================
    // PART C: ws-client.mjs (RFC 6455 Ping/Pong + Fragmented Frames + waitForAgentConnection)
    // =========================================================================
    const mockWsFrag = await startMockAdminWsServer({
      initialSessions: [
        {
          code: "555111",
          status: "online",
          hostname: "FRAG-HOST",
          os: "linux",
          arch: "x86_64",
          user: "alice",
          connected_at: new Date().toISOString(),
        },
      ],
      sendFragmented: true,
    });
    try {
      const immediateRes = await waitForAgentConnection(mockWsFrag.url, TEST_TOKEN, { timeoutSec: 5 });
      assert.equal(immediateRes.connected, true);
      assert.equal(immediateRes.timedOut, false);
      assert.equal(immediateRes.session.hostname, "FRAG-HOST");
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(mockWsFrag.sawPong(), true, "Expected RFC 6455 PONG reply to interleaved PING");

      // Bad token fails fast with 401
      const badTokRes = await waitForAgentConnection(mockWsFrag.url, "wrong-admin-token-0000", {
        timeoutSec: 5,
      });
      assert.equal(badTokRes.connected, false);
      assert.equal(badTokRes.timedOut, false);
      assert.match(badTokRes.error, /401/);
    } finally {
      await mockWsFrag.close();
    }

    const mockWsDelayed = await startMockAdminWsServer({ initialSessions: [] });
    try {
      const waitPromise = waitForAgentConnection(mockWsDelayed.url, TEST_TOKEN, { timeoutSec: 5 });
      setTimeout(() => {
        mockWsDelayed.broadcast({
          type: "agent_connected",
          session: {
            code: "888222",
            status: "online",
            hostname: "DELAYED-HOST",
            os: "darwin",
            arch: "arm64",
            user: "bob",
            connected_at: new Date().toISOString(),
          },
        });
      }, 150);
      const delayedRes = await waitPromise;
      assert.equal(delayedRes.connected, true);
      assert.equal(delayedRes.session.code, "888222");
      assert.equal(delayedRes.session.hostname, "DELAYED-HOST");

      // Timeout path
      const timeoutRes = await waitForAgentConnection(mockWsDelayed.url, TEST_TOKEN, { timeoutSec: 1 });
      assert.equal(timeoutRes.connected, false);
      assert.equal(timeoutRes.timedOut, true);
    } finally {
      await mockWsDelayed.close();
    }
    pass("ws-client.mjs handles fragmented frames, interleaved Ping/Pong, 401, live events, and timeout");

    // =========================================================================
    // PART D: Real LAN End-to-End Lifecycle (spawning real relay/relay_server.py!)
    // =========================================================================
    const pyCheck = detectPython();
    const nodeCheck = detectNode();
    assert.equal(pyCheck.ok, true, `Python 3.10+ required for LAN test: ${pyCheck.hint}`);
    assert.equal(nodeCheck.ok, true);

    const lanPort = await findAvailablePort("0.0.0.0", 0);
    const e2eClient = createMcpClient({
      REMOTE_ASSIST_HOME: tmpAssistHome,
    });
    let simAgentWs = null;

    try {
      const startRes = await e2eClient.request("tools/call", {
        name: "remote_start_assist",
        arguments: {
          mode: "lan",
          host: "127.0.0.1",
          port: lanPort,
          ttl_sec: 120,
        },
      });
      assert.ok(!startRes.result.isError, `remote_start_assist failed: ${startRes.result.content[0].text}`);
      const startText = startRes.result.content[0].text;
      const runtimeAfterStart = loadRuntimeState();
      assert.ok(runtimeAfterStart && runtimeAfterStart.pid > 0, "Expected runtime.json after start");
      assert.ok(
        !startText.includes(runtimeAfterStart.adminToken),
        "SECURITY VIOLATION: adminToken leaked in remote_start_assist output!"
      );
      const webUrlMatch = startText.match(/http:\/\/127\.0\.0\.1:\d+\/s\/([A-Za-z0-9_-]+)/);
      assert.ok(webUrlMatch, `Expected web_url in start output:\n${startText}`);
      const inviteToken = webUrlMatch[1];

      // Start waiting for connection in parallel, then connect simulated agent probe
      const waitCall = e2eClient.request("tools/call", {
        name: "remote_wait_for_connection",
        arguments: { timeout_sec: 15 },
      });

      await new Promise((r) => setTimeout(r, 200));

      const agentRegistered = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Simulated agent registration timed out")), 5000);
        simAgentWs = openRawWebSocket(
          `ws://127.0.0.1:${runtimeAfterStart.port}/ws/agent?invite=${inviteToken}`,
          {
            onOpen: () => {
              simAgentWs.sendText(
                JSON.stringify({
                  type: "register",
                  hostname: "E2E-LAN-PEER",
                  os: "windows",
                  arch: "AMD64",
                  user: "e2euser",
                  cwd: "C:\\Temp",
                })
              );
            },
            onText: (txt) => {
              const msg = JSON.parse(txt);
              if (msg.type === "registered") {
                clearTimeout(timer);
                resolve(msg);
              }
            },
            onError: (err) => {
              clearTimeout(timer);
              reject(err);
            },
          }
        );
      });
      assert.ok(agentRegistered.code);

      const waitOut = await waitCall;
      assert.ok(!waitOut.result.isError, `remote_wait_for_connection failed: ${waitOut.result.content[0].text}`);
      const waitJson = JSON.parse(waitOut.result.content[0].text);
      assert.equal(waitJson.connected, true);
      assert.equal(waitJson.session.hostname, "E2E-LAN-PEER");
      assert.equal(waitJson.session.code, agentRegistered.code);

      // Verify remote_list_sessions & remote_assist_status see the live peer
      const liveList = await e2eClient.request("tools/call", {
        name: "remote_list_sessions",
        arguments: {},
      });
      assert.ok(!liveList.result.isError);
      assert.match(liveList.result.content[0].text, /E2E-LAN-PEER/);

      const statusOut = await e2eClient.request("tools/call", {
        name: "remote_assist_status",
        arguments: {},
      });
      assert.ok(!statusOut.result.isError);
      assert.ok(!statusOut.result.content[0].text.includes(runtimeAfterStart.adminToken));
      const statusJson = JSON.parse(statusOut.result.content[0].text);
      assert.equal(statusJson.local_lan_relay.running, true);
      assert.equal(statusJson.local_lan_relay.healthy, true);
      assert.equal(statusJson.sessions.length, 1);

      // Disconnect session via MCP tool
      const discOut = await e2eClient.request("tools/call", {
        name: "remote_disconnect_session",
        arguments: {},
      });
      assert.ok(!discOut.result.isError);
      assert.match(discOut.result.content[0].text, new RegExp(agentRegistered.code));

      // Stop local LAN relay and verify PID is cleanly terminated
      const spawnedPid = runtimeAfterStart.pid;
      const stopOut = await e2eClient.request("tools/call", {
        name: "remote_stop_local_assist",
        arguments: {},
      });
      assert.ok(!stopOut.result.isError);
      const stopJson = JSON.parse(stopOut.result.content[0].text);
      assert.equal(stopJson.stopped, true);
      assert.equal(stopJson.pid, spawnedPid);
      assert.equal(isPidAlive(spawnedPid), false, "Local LAN relay PID should be terminated");
      assert.equal(loadRuntimeState(), null);
      assert.equal((await getLocalLanStatus()).running, false);
    } finally {
      if (simAgentWs) simAgentWs.close();
      await e2eClient.close();
      await stopLocalLan();
    }
    pass("real LAN end-to-end lifecycle (start -> real relay -> wait_for_connection -> disconnect -> stop) passes");

    // =========================================================================
    // PART E: Cross-Platform Local Web Console HTTP API + SSE Smoke Test
    // =========================================================================
    const webConsole = await startWebConsole({ port: 0, openBrowser: false });
    try {
      assert.match(webConsole.url, /^http:\/\/127\.0\.0\.1:\d+$/);

      // GET /
      const htmlRes = await httpJson(`${webConsole.url}/`);
      assert.equal(htmlRes.status, 200);
      assert.match(htmlRes.text, /Remote MCP Assist/);
      assert.match(htmlRes.text, /dynamic-favicon/);
      assert.doesNotMatch(htmlRes.text, /https?:\/\/cdn\.|unpkg\.com|jsdelivr\.net/i);

      // Profile CRUD via HTTP API — raw admin_token MUST NEVER leak back!
      const secretSrvToken = "web-console-secret-token-abcdef0123456789";
      const addProf = await httpJson(`${webConsole.url}/api/profiles`, "POST", {
        name: "my-ip-vps",
        mode: "server",
        relay_url: "http://203.0.113.55:19443",
        admin_token: secretSrvToken,
        activate: false,
      });
      assert.equal(addProf.status, 200);
      assert.equal(addProf.json.ok, true);
      assert.ok(!addProf.text.includes(secretSrvToken), "SECURITY VIOLATION: admin_token leaked by POST /api/profiles!");

      const state1 = await httpJson(`${webConsole.url}/api/state`);
      assert.equal(state1.status, 200);
      assert.equal(state1.json.ok, true);
      assert.ok(!state1.text.includes(secretSrvToken), "SECURITY VIOLATION: admin_token leaked by GET /api/state!");
      assert.equal(state1.json.profiles["my-ip-vps"].has_token, true);

      const actRes = await httpJson(`${webConsole.url}/api/profiles/activate`, "POST", { name: "my-ip-vps" });
      assert.equal(actRes.status, 200);
      assert.equal(actRes.json.active_profile, "my-ip-vps");

      const delProf = await httpJson(`${webConsole.url}/api/profiles/my-ip-vps`, "DELETE");
      assert.equal(delProf.status, 200);
      assert.equal(delProf.json.active_profile, "lan");

      // Start local LAN + create invite + verify SSE stream reports yellow status + stop LAN
      const webLanPort = await findAvailablePort("0.0.0.0", 0);
      const lanStart = await httpJson(`${webConsole.url}/api/lan/start`, "POST", {
        host: "127.0.0.1",
        port: webLanPort,
      });
      assert.equal(lanStart.status, 200);
      assert.equal(lanStart.json.ok, true);
      const rtWeb = loadRuntimeState();
      assert.ok(rtWeb && rtWeb.adminToken);
      assert.ok(!lanStart.text.includes(rtWeb.adminToken), "SECURITY VIOLATION: adminToken leaked by /api/lan/start!");

      const invResp = await httpJson(`${webConsole.url}/api/invite`, "POST", { ttl_sec: 180 });
      assert.equal(invResp.status, 200);
      assert.equal(invResp.json.ok, true);
      assert.match(invResp.json.invite.web_url, new RegExp(`^http://127\\.0\\.0\\.1:${webLanPort}/s/`));
      assert.ok(!invResp.text.includes(rtWeb.adminToken), "SECURITY VIOLATION: adminToken leaked by /api/invite!");

      const sseEv = await readFirstSseEvent(`${webConsole.url}/api/events`, 5000);
      assert.equal(sseEv.status, 200);
      assert.match(sseEv.block, /event: state/);
      const dataLine = sseEv.block
        .split("\n")
        .find((l) => l.startsWith("data: "));
      assert.ok(dataLine, "Expected SSE data line");
      assert.ok(!dataLine.includes(rtWeb.adminToken), "SECURITY VIOLATION: adminToken leaked into SSE stream!");
      const sseState = JSON.parse(dataLine.slice("data: ".length));
      assert.equal(sseState.statusColor, "yellow");
      assert.ok(sseState.pendingInvites >= 1);

      const auditRes = await httpJson(`${webConsole.url}/api/audit?limit=10`);
      assert.equal(auditRes.status, 200);
      assert.equal(auditRes.json.ok, true);
      assert.ok(Array.isArray(auditRes.json.entries));

      const lanStop = await httpJson(`${webConsole.url}/api/lan/stop`, "POST", {});
      assert.equal(lanStop.status, 200);
      assert.equal(lanStop.json.stopped, true);
      assert.equal((await getLocalLanStatus()).running, false);
    } finally {
      await webConsole.close();
      await stopLocalLan();
    }
    pass("web-console.mjs HTTP API, profile CRUD, SSE live stream, LAN start/stop, and zero token leak pass");

    console.log(`\nALL ${passed} TESTS PASSED.`);
  } finally {
    await stopLocalLan().catch(() => {});
    await relay.close();
    if (prevAssistHome === undefined) delete process.env.REMOTE_ASSIST_HOME;
    else process.env.REMOTE_ASSIST_HOME = prevAssistHome;
    if (prevRelayUrl === undefined) delete process.env.RELAY_URL;
    else process.env.RELAY_URL = prevRelayUrl;
    if (prevRelayToken === undefined) delete process.env.RELAY_ADMIN_TOKEN;
    else process.env.RELAY_ADMIN_TOKEN = prevRelayToken;
    if (prevRelayProxy === undefined) delete process.env.RELAY_PROXY;
    else process.env.RELAY_PROXY = prevRelayProxy;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
