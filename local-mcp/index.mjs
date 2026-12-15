#!/usr/bin/env node
/**
 * remote-mcp-assist v3.0 — Zero-dependency Node.js ESM stdio MCP server.
 *
 * Bridges local Antigravity MCP calls over JSON-RPC 2.0 (stdin/stdout)
 * to either an on-demand local LAN / Virtual LAN (Tailscale / ZeroTier) relay
 * or a self-hosted remote relay server (domain HTTPS or pure-IP HTTP).
 *
 * Features:
 * - Hot-reads ~/.remote-mcp-assist/config.json & runtime.json per tool call (never exits when env token is unset)
 * - Pure 1-to-1 zero-code auto-matching (picks latest `online` session when `code` is omitted)
 * - 17 MCP tools:
 *   - Session Lifecycle (5): `remote_start_assist`, `remote_wait_for_connection`, `remote_assist_status`,
 *     `remote_disconnect_session`, `remote_stop_local_assist`
 *   - Diagnostics (3): `remote_list_sessions`, `remote_system_info`, `remote_quick_diagnose`
 *   - Smart Sync-to-Async Commands (3): `remote_run_command`, `remote_job_status`, `remote_job_cancel`
 *   - Safe Text & Config Ops (4): `remote_read_file`, `remote_write_file`, `remote_edit_file`, `remote_list_dir`
 *   - Verified Binary Transfer (2, <=20 MiB, 1 MiB chunks + SHA-256): `remote_upload_file`, `remote_download_file`
 * - Silent daily JSONL audit logging to ~/.remote-mcp-assist/logs/audit-YYYY-MM-DD.jsonl
 *   with dynamic secret/token redaction and zero base64 bloat
 * - Direct HTTP/HTTPS + built-in net/tls HTTP CONNECT proxy support
 *
 * Diagnostics are written exclusively to stderr; stdout is reserved strictly
 * for newline-delimited JSON-RPC 2.0 frames.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import {
  getPaths,
  loadConfig,
  loadRuntimeState,
  resolveActiveTarget,
} from "./config-store.mjs";
import { detectLanCandidates, isPrivateHost } from "./network-utils.mjs";
import {
  detectNode,
  detectPython,
  getLocalLanStatus,
  startLocalLan,
  stopLocalLan,
} from "./runtime-manager.mjs";
import { parseProxyUrl, relayHttpRequest, waitForAgentConnection } from "./ws-client.mjs";

const SERVER_NAME = "remote-mcp-assist";
const SERVER_VERSION = "3.0.0";
const DEFAULT_PROTOCOL_VERSION = "2024-11-05";
const MAX_TRANSFER_BYTES = 20 * 1024 * 1024; // 20 MiB max binary upload/download
const TRANSFER_CHUNK_BYTES = 1024 * 1024; // 1 MiB raw (~1.37 MiB base64 < 2 MiB WS frame cap)

function log(msg) {
  process.stderr.write(`[${SERVER_NAME}] ${msg}\n`);
}

function getAuditDir() {
  return (process.env.REMOTE_AUDIT_DIR || "").trim() || getPaths().logsDir;
}

function getDownloadsDir() {
  return (process.env.REMOTE_DOWNLOADS_DIR || "").trim() || getPaths().downloadsDir;
}

// Lightweight cache of recently seen sessions for audit log enrichment (code -> {hostname, user})
const sessionMetaCache = new Map();

function getLocalDateStr(d = new Date()) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function collectKnownSecrets(extraSecret = null) {
  const secrets = new Set();
  const add = (val) => {
    if (typeof val === "string" && val.trim().length >= 8) {
      secrets.add(val.trim());
    }
  };
  add(extraSecret);
  add(process.env.RELAY_ADMIN_TOKEN);
  try {
    const rt = loadRuntimeState();
    add(rt?.adminToken);
  } catch {
    // ignore
  }
  try {
    const cfg = loadConfig();
    for (const prof of Object.values(cfg.profiles || {})) {
      add(prof?.admin_token);
    }
  } catch {
    // ignore
  }
  return Array.from(secrets);
}

function sanitizeForAudit(text, maxLen = 300, extraSecret = null) {
  if (typeof text !== "string") return "";
  let s = text;
  for (const secret of collectKnownSecrets(extraSecret)) {
    s = s.split(secret).join("[REDACTED]");
  }
  s = s
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]")
    .replace(/([?&](?:invite|lease|token)=)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]")
    .replace(
      /((?:RELAY_ADMIN_TOKEN|admin_token|lease_token|invite_token)\s*[:=]\s*["']?)[^\s"',}]+/gi,
      "$1[REDACTED]"
    );
  s = s.replace(/\r?\n/g, " ").trim();
  if (s.length > maxLen) {
    s = `${s.slice(0, maxLen - 3)}...`;
  }
  return s;
}

function writeAuditEntry(entry, activeSecret = null) {
  try {
    const auditDir = getAuditDir();
    fs.mkdirSync(auditDir, { recursive: true });
    const filePath = path.join(auditDir, `audit-${getLocalDateStr()}.jsonl`);
    const safeEntry = {
      ts: new Date().toISOString(),
      tool: entry.tool,
      code: entry.code ?? null,
      hostname: entry.hostname ?? null,
      user: entry.user ?? null,
      summary: sanitizeForAudit(entry.summary || "", 300, activeSecret),
      duration_ms: Math.max(0, Math.round(entry.duration_ms || 0)),
      ok: Boolean(entry.ok),
      status: entry.status || (entry.ok ? "ok" : "error"),
      exit_code: entry.exit_code ?? null,
      job_id: entry.job_id ?? null,
      error: entry.error ? sanitizeForAudit(entry.error, 300, activeSecret) : null,
    };
    fs.appendFileSync(filePath, `${JSON.stringify(safeEntry)}\n`, "utf8");
  } catch (err) {
    log(`Audit log write warning: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function sanitizeDownloadBasename(remotePath) {
  const parts = String(remotePath || "")
    .split(/[\\/]+/)
    .filter((p) => p.length > 0);
  let base = parts.length > 0 ? parts[parts.length - 1] : "download.bin";
  base = base.replace(/[<>:"/\\|?*\x00-\x1f]/g, "_").replace(/[. ]+$/g, "");
  if (!base || base === "." || base === "..") {
    base = "download.bin";
  }
  if (base.length > 180) {
    const ext = path.extname(base).slice(0, 20);
    base = `${base.slice(0, 180 - ext.length)}${ext}`;
  }
  return base;
}

function computeFileSha256(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.allocUnsafe(TRANSFER_CHUNK_BYTES);
  try {
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function sanitizeProfilesForOutput(profiles) {
  const out = {};
  for (const [name, p] of Object.entries(profiles || {})) {
    if (!p || typeof p !== "object") continue;
    if (p.mode === "lan") {
      out[name] = {
        mode: "lan",
        host: p.host || "auto",
        port: p.port || 19443,
        invite_ttl_sec: p.invite_ttl_sec || 900,
      };
    } else {
      out[name] = {
        mode: "server",
        relay_url: p.relay_url || "",
        proxy: p.proxy || "",
        invite_ttl_sec: p.invite_ttl_sec || 900,
        has_token: Boolean(p.admin_token),
      };
    }
  }
  return out;
}

function sanitizeTargetForOutput(target) {
  if (!target) return null;
  return {
    source: target.source,
    mode: target.mode,
    profile_name: target.profileName ?? null,
    public_url: target.publicUrl ?? null,
    local_url: target.localUrl ?? null,
    proxy: target.proxy || "",
    host: target.host ?? null,
    port: target.port ?? null,
    invite_ttl_sec: target.inviteTtlSec ?? 900,
    runtime_alive: Boolean(target.runtimeAlive),
    has_token: Boolean(target.adminToken),
  };
}

function resolveTargetOrError(override = {}) {
  let target;
  try {
    target = resolveActiveTarget(override);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  if (target.mode === "lan" && !target.runtimeAlive) {
    return {
      ok: false,
      error:
        "当前处于局域网 / Tailscale 直连模式，本地中转服务尚未启动。请先调用 remote_start_assist 启动本地中转并生成协助链接，或切换到已配置的自备服务器 Profile。",
    };
  }

  if (!target.relayUrl || !target.adminToken) {
    return {
      ok: false,
      error:
        '尚未配置可用的中转服务地址或管理员令牌。请先添加自备服务器 Profile，或调用 remote_start_assist(mode="lan") 使用局域网直连。',
    };
  }

  try {
    const parsed = new URL(target.relayUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { ok: false, error: `Unsupported relay URL protocol: ${parsed.protocol}` };
    }
    if (target.proxy) {
      parseProxyUrl(target.proxy);
    }
  } catch (err) {
    return {
      ok: false,
      error: `Invalid relay or proxy configuration: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  return { ok: true, target };
}

async function relayRequest(target, method, apiPath, bodyObj, timeoutMs) {
  return relayHttpRequest({
    relayUrl: target.relayUrl,
    adminToken: target.adminToken,
    proxy: target.proxy || "",
    method,
    apiPath,
    body: bodyObj,
    timeoutMs,
    userAgent: `${SERVER_NAME}/${SERVER_VERSION}`,
  });
}

function toolOk(text) {
  return {
    content: [{ type: "text", text }],
  };
}

function toolError(text) {
  return {
    content: [{ type: "text", text }],
    isError: true,
  };
}

function requireNonEmptyString(obj, field) {
  const val = obj?.[field];
  if (typeof val !== "string" || val.trim().length === 0) {
    return { ok: false, error: `Invalid argument '${field}': must be a non-empty string.` };
  }
  return { ok: true, value: val };
}

function formatHttpError(res, code) {
  if (res.status === 401) {
    return "Relay authentication failed (HTTP 401): verify admin token.";
  }
  if (res.status === 404) {
    return code
      ? `Remote session '${code}' not found or disconnected (HTTP 404). Call remote_list_sessions to check active sessions.`
      : "Relay endpoint not found (HTTP 404).";
  }
  if (res.status === 502) {
    return "Remote machine disconnected while handling the request (HTTP 502). Wait a few seconds for auto-reconnect and retry.";
  }
  if (res.status === 504) {
    return "Remote tool invocation timed out waiting for the remote machine (HTTP 504).";
  }
  const detail =
    (res.json && typeof res.json.error === "string" && res.json.error) ||
    res.text.slice(0, 400).trim() ||
    "empty response";
  return `Relay returned HTTP ${res.status}: ${detail}`;
}

async function fetchSessionsList(target, timeoutMs = 20_000) {
  const res = await relayRequest(target, "GET", "api/sessions", undefined, timeoutMs);
  if (res.status < 200 || res.status >= 300) {
    return { ok: false, error: formatHttpError(res) };
  }
  if (!res.json || !Array.isArray(res.json.sessions)) {
    return {
      ok: false,
      error: `Relay returned unexpected payload for /api/sessions: ${res.text.slice(0, 300)}`,
    };
  }
  for (const s of res.json.sessions) {
    if (s && s.code) {
      sessionMetaCache.set(String(s.code), {
        hostname: s.hostname ?? null,
        user: s.user ?? null,
      });
    }
  }
  return { ok: true, sessions: res.json.sessions };
}

function formatSessionsList(sessions) {
  const lines = [];
  for (const s of sessions) {
    const parts = [
      `code=${s.code ?? ""}`,
      `status=${s.status ?? "online"}`,
      `hostname=${s.hostname ?? ""}`,
      `os=${s.os ?? ""}`,
      `arch=${s.arch ?? ""}`,
      `user=${s.user ?? ""}`,
      `cwd=${s.cwd ?? ""}`,
    ];
    if (s.connected_at) {
      parts.push(`connected_at=${s.connected_at}`);
    }
    if (s.last_seen) {
      parts.push(`last_seen=${s.last_seen}`);
    }
    lines.push(`- ${parts.join(" | ")}`);
  }
  return lines.join("\n");
}

function pickLatestSession(sessions) {
  let bestIdx = sessions.length - 1;
  let bestTs = Date.parse(sessions[bestIdx]?.connected_at || "");
  for (let i = sessions.length - 2; i >= 0; i--) {
    const ts = Date.parse(sessions[i]?.connected_at || "");
    if (!Number.isNaN(ts) && (Number.isNaN(bestTs) || ts > bestTs)) {
      bestTs = ts;
      bestIdx = i;
    }
  }
  return sessions[bestIdx];
}

async function resolveSessionCode(target, rawCode) {
  if (rawCode !== undefined && rawCode !== null) {
    if (typeof rawCode !== "string") {
      return { ok: false, error: "Invalid argument 'code': must be a string." };
    }
    const trimmed = rawCode.trim();
    if (trimmed.length > 0) {
      const cached = sessionMetaCache.get(trimmed);
      return {
        ok: true,
        code: trimmed,
        autoMatched: false,
        hostname: cached?.hostname ?? null,
        user: cached?.user ?? null,
      };
    }
  }

  const fetched = await fetchSessionsList(target);
  if (!fetched.ok) return fetched;

  const { sessions } = fetched;
  if (sessions.length === 0) {
    return {
      ok: false,
      error:
        "当前没有在线的远程电脑 (0 active sessions)。可直接调用 remote_start_assist 生成协助链接，或在本地 Web 控制台点击「启动并复制协助链接」发给对方，待对方打开连上后再重试。",
    };
  }

  const onlineSessions = sessions.filter((s) => !s.status || s.status === "online");
  if (onlineSessions.length === 0) {
    return {
      ok: false,
      error:
        "对方网络波动正在自动重连 (status=reconnecting)，请稍候几秒待连接恢复后再重试。",
    };
  }

  const latest = pickLatestSession(onlineSessions);
  const autoCode = String(latest?.code ?? "").trim();
  if (!autoCode) {
    return { ok: false, error: "Active session is missing a valid session code." };
  }
  log(`Auto-selected latest online session ${autoCode} (${latest.hostname ?? "unknown"})`);
  return {
    ok: true,
    code: autoCode,
    autoMatched: true,
    hostname: latest.hostname ?? null,
    user: latest.user ?? null,
  };
}

async function invokeRemote(target, code, tool, args, relayTimeoutSec, httpTimeoutMs) {
  const res = await relayRequest(
    target,
    "POST",
    "api/invoke",
    {
      code,
      tool,
      args,
      timeout_sec: relayTimeoutSec,
    },
    httpTimeoutMs
  );

  if (res.status < 200 || res.status >= 300) {
    return { ok: false, error: formatHttpError(res, code) };
  }
  if (!res.json || typeof res.json !== "object") {
    return {
      ok: false,
      error: `Relay returned non-JSON response (HTTP ${res.status}): ${res.text.slice(0, 300)}`,
    };
  }
  if (res.json.ok !== true) {
    const errMsg =
      typeof res.json.error === "string" && res.json.error
        ? res.json.error
        : "Remote probe returned an unspecified error.";
    return { ok: false, error: `Remote error: ${errMsg}` };
  }
  return { ok: true, data: res.json.data ?? {} };
}

const TOOLS = [
  // --- 5 new v3.0 Lifecycle Tools ---
  {
    name: "remote_start_assist",
    description:
      "Start a remote assistance session and mint a one-time invite link to forward to the remote peer. In 'lan' mode (or when active profile is 'lan'), automatically ensures the local LAN/Tailscale relay is running. Returns ready-to-share web link, Windows PowerShell command, and macOS/Linux command (never exposes admin_token).",
    inputSchema: {
      type: "object",
      properties: {
        mode: {
          type: "string",
          enum: ["auto", "lan", "server"],
          description:
            "Connectivity mode: 'auto' (default, uses active profile or env), 'lan' (local LAN / Tailscale direct relay), or 'server' (self-hosted VPS profile).",
        },
        profile: {
          type: "string",
          description: "Optional saved profile name to use (e.g. 'lan' or a named self-hosted server profile).",
        },
        host: {
          type: "string",
          description: "Optional LAN/Tailscale IP address for 'lan' mode (default 'auto').",
        },
        port: {
          type: "integer",
          description: "Optional listen port for 'lan' mode (default 19443, range 1-65535).",
          minimum: 1,
          maximum: 65535,
        },
        ttl_sec: {
          type: "integer",
          description: "Optional invite link expiration in seconds (default 900 = 15 minutes, range 1-86400).",
          minimum: 1,
          maximum: 86400,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "remote_wait_for_connection",
    description:
      "Wait in real time over /ws/admin for the remote computer to come online. Returns immediately if an online session already exists; otherwise waits until agent_connected or timeout_sec elapses.",
    inputSchema: {
      type: "object",
      properties: {
        timeout_sec: {
          type: "integer",
          description: "Maximum seconds to wait for the remote peer to connect (default 120, range 1-300).",
          minimum: 1,
          maximum: 300,
        },
        profile: {
          type: "string",
          description: "Optional profile name to watch (defaults to currently active target).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "remote_assist_status",
    description:
      "Inspect current Remote MCP Assist status: active profile/mode, all configured profiles (tokens masked), detected LAN & Tailscale IP candidates, local LAN relay process status, live remote sessions, and local Python/Node readiness.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "remote_disconnect_session",
    description:
      "Actively disconnect the current remote assistance session on the relay server (DELETE /api/sessions/{code}). Omit 'code' in 1-to-1 mode to disconnect the latest active session.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description: "Optional 6-digit session code to disconnect. Omit to disconnect the latest session.",
        },
        profile: {
          type: "string",
          description: "Optional profile name to target (defaults to currently active target).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "remote_stop_local_assist",
    description:
      "Disconnect any active session on the local LAN relay and terminate the local LAN relay process, freeing its port and memory.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },

  // --- 12 Core v2.1 Troubleshooting & File Tools ---
  {
    name: "remote_list_sessions",
    description:
      "List all currently connected remote sessions on the relay server (status, hostname, OS, arch, user, cwd, connected_at, last_seen).",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "remote_system_info",
    description:
      "Query system information (hostname, OS, architecture, user, is_admin, working directory, shell) from the connected remote machine. Omit 'code' (default 1-to-1 mode) to automatically target the latest online session.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "remote_quick_diagnose",
    description:
      "Run a fast 1-call system health snapshot on the remote machine returning OS version, is_admin privilege, uptime, CPU/memory/disks, network IPs/DNS/system proxy/internet connectivity, and recent system/application errors. Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        event_count: {
          type: "integer",
          description:
            "Optional max number of recent system/application error events to collect (default 10, range 1-30).",
          minimum: 1,
          maximum: 30,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "remote_run_command",
    description:
      "Run a shell command on the connected remote machine (PowerShell on Windows, /bin/sh on Unix) with smart sync-to-async execution. Fast commands finishing within wait_sec (default 25s, max 55s) return full output immediately; slower commands return status='running' with a job_id for polling via remote_job_status or cancelling via remote_job_cancel. Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        command: {
          type: "string",
          description: "Shell command to execute on the remote machine.",
        },
        cwd: {
          type: "string",
          description: "Optional working directory for command execution.",
        },
        wait_sec: {
          type: "number",
          description:
            "Seconds to wait synchronously before returning a running job_id (default 25, range 1-55).",
          minimum: 1,
          maximum: 55,
        },
        max_duration_sec: {
          type: "number",
          description:
            "Maximum total background runtime in seconds before the remote probe kills the process tree (default 1800, range 5-7200).",
          minimum: 5,
          maximum: 7200,
        },
      },
      required: ["command"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_job_status",
    description:
      "Poll the status and latest output tails of a background command started by remote_run_command. Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        job_id: {
          type: "string",
          description: "Job ID returned by remote_run_command when status is 'running'.",
        },
        tail_bytes: {
          type: "integer",
          description:
            "Optional max trailing bytes per stream to return (default 65536, max 262144).",
          minimum: 1,
          maximum: 262144,
        },
      },
      required: ["job_id"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_job_cancel",
    description:
      "Terminate a running background command and its entire process tree on the remote machine. Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        job_id: {
          type: "string",
          description: "Job ID of the background command to cancel.",
        },
      },
      required: ["job_id"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_read_file",
    description:
      "Read a UTF-8 text file from the connected remote machine. Omit 'code' (default 1-to-1 mode) to automatically target the latest online session.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        path: {
          type: "string",
          description: "Path to the file on the remote machine.",
        },
        max_bytes: {
          type: "integer",
          description: "Optional maximum bytes to read (default 131072, max 524288).",
          minimum: 1,
          maximum: 524288,
        },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_write_file",
    description:
      "Write UTF-8 text content to a file on the connected remote machine, creating parent directories if needed. Omit 'code' (default 1-to-1 mode) to automatically target the latest online session.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        path: {
          type: "string",
          description: "Destination file path on the remote machine.",
        },
        content: {
          type: "string",
          description: "UTF-8 text content to write.",
        },
      },
      required: ["path", "content"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_edit_file",
    description:
      "Safely apply an exact UTF-8 string replacement inside an existing file on the remote machine, preserving BOM and automatically writing a .bak backup (without overwriting existing backups). Fails safely without modifying the file if old_text has 0 matches or multiple matches when replace_all is false. Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        path: {
          type: "string",
          description: "Path to the existing text/config file on the remote machine.",
        },
        old_text: {
          type: "string",
          description: "Exact non-empty substring to replace.",
        },
        new_text: {
          type: "string",
          description: "Replacement substring (may be empty to remove old_text).",
        },
        replace_all: {
          type: "boolean",
          description: "Replace all occurrences instead of requiring a single unique match (default false).",
        },
        backup: {
          type: "boolean",
          description: "Save a pre-edit .bak backup before writing (default true).",
        },
      },
      required: ["path", "old_text", "new_text"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_list_dir",
    description:
      "List files and subdirectories in a directory on the connected remote machine. Omit 'code' (default 1-to-1 mode) to automatically target the latest online session.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        path: {
          type: "string",
          description: "Directory path on the remote machine.",
        },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_upload_file",
    description:
      "Upload a local file (binary or text, up to 20 MiB) to the remote machine using 1 MiB chunks with end-to-end SHA-256 verification. Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        local_path: {
          type: "string",
          description: "Absolute path to the source file on this local machine (max 20 MiB).",
        },
        remote_path: {
          type: "string",
          description: "Destination file path on the remote machine.",
        },
      },
      required: ["local_path", "remote_path"],
      additionalProperties: false,
    },
  },
  {
    name: "remote_download_file",
    description:
      "Download a file (binary or text, up to 20 MiB) from the remote machine using 1 MiB chunks with atomic .part write and SHA-256 verification. Defaults local_path to ~/.remote-mcp-assist/downloads/<safe_basename> (or REMOTE_DOWNLOADS_DIR). Omit 'code' in 1-to-1 mode.",
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description:
            "Optional session code. Leave omitted in normal 1-to-1 use to automatically target the latest online session.",
        },
        remote_path: {
          type: "string",
          description: "Path to the source file on the remote machine (max 20 MiB).",
        },
        local_path: {
          type: "string",
          description:
            "Optional destination path on this local machine. Defaults to ~/.remote-mcp-assist/downloads/<safe_basename>.",
        },
      },
      required: ["remote_path"],
      additionalProperties: false,
    },
  },
];

function formatCommandOutput(d, fallbackJobId) {
  const status = typeof d.status === "string" && d.status ? d.status : "done";
  const jobId = d.job_id ?? fallbackJobId ?? null;

  if (status === "running") {
    const headerLines = [
      "status: running",
      ...(jobId ? [`job_id: ${jobId}`] : []),
      ...(d.elapsed_sec !== undefined ? [`elapsed_sec: ${d.elapsed_sec}`] : []),
    ];
    const stdoutTail = typeof d.stdout_tail === "string" ? d.stdout_tail : "";
    const stderrTail = typeof d.stderr_tail === "string" ? d.stderr_tail : "";
    const sections = [headerLines.join("\n")];
    if (stdoutTail.length > 0) sections.push(`--- stdout_tail ---\n${stdoutTail}`);
    if (stderrTail.length > 0) sections.push(`--- stderr_tail ---\n${stderrTail}`);
    if (stdoutTail.length === 0 && stderrTail.length === 0) sections.push("(no output yet)");
    if (jobId) {
      sections.push(
        `[async] Command is still running. Poll with remote_job_status(job_id="${jobId}") or stop with remote_job_cancel(job_id="${jobId}").`
      );
    }
    return {
      text: sections.join("\n"),
      auditStatus: "running",
      exitCode: null,
      jobId,
    };
  }

  const headerLines = [
    `status: ${status}`,
    ...(jobId ? [`job_id: ${jobId}`] : []),
    `exit_code: ${d.exit_code ?? "unknown"}`,
    `timed_out: ${Boolean(d.timed_out)}`,
    ...(d.elapsed_sec !== undefined ? [`elapsed_sec: ${d.elapsed_sec}`] : []),
  ];
  const stdout =
    typeof d.stdout === "string"
      ? d.stdout
      : typeof d.stdout_tail === "string"
        ? d.stdout_tail
        : "";
  const stderr =
    typeof d.stderr === "string"
      ? d.stderr
      : typeof d.stderr_tail === "string"
        ? d.stderr_tail
        : "";
  const sections = [headerLines.join("\n")];
  if (stdout.length > 0) sections.push(`--- stdout ---\n${stdout}`);
  if (stderr.length > 0) sections.push(`--- stderr ---\n${stderr}`);
  if (stdout.length === 0 && stderr.length === 0) sections.push("(no output)");

  return {
    text: sections.join("\n"),
    auditStatus: status,
    exitCode: typeof d.exit_code === "number" ? d.exit_code : null,
    jobId,
  };
}

async function executeTool(name, rawArgs) {
  const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
  const startedAt = Date.now();
  let activeSecret = null;
  const audit = {
    tool: name,
    code: null,
    hostname: null,
    user: null,
    summary: "",
    ok: false,
    status: "error",
    exit_code: null,
    job_id: null,
    error: null,
  };

  const finishOk = (text, extra = {}) => {
    Object.assign(audit, extra, { ok: true, duration_ms: Date.now() - startedAt });
    if (!extra.status) audit.status = "ok";
    writeAuditEntry(audit, activeSecret);
    return toolOk(text);
  };

  const finishErr = (msg) => {
    audit.ok = false;
    audit.status = "error";
    audit.error = msg;
    audit.duration_ms = Date.now() - startedAt;
    writeAuditEntry(audit, activeSecret);
    return toolError(msg);
  };

  const attachTarget = (resolved) => {
    audit.code = resolved.code;
    audit.hostname = resolved.hostname ?? null;
    audit.user = resolved.user ?? null;
  };

  try {
    switch (name) {
      case "remote_start_assist": {
        const modeArg = typeof args.mode === "string" ? args.mode.trim().toLowerCase() : "auto";
        if (modeArg && !["auto", "lan", "server"].includes(modeArg)) {
          audit.summary = `invalid mode ${modeArg}`;
          return finishErr("Invalid argument 'mode': must be 'auto', 'lan', or 'server'.");
        }
        let ttlSec;
        if (args.ttl_sec !== undefined && args.ttl_sec !== null) {
          const parsed = Number(args.ttl_sec);
          if (!Number.isFinite(parsed) || parsed < 1 || parsed > 86400) {
            audit.summary = "invalid ttl_sec";
            return finishErr("Invalid argument 'ttl_sec': must be an integer between 1 and 86400.");
          }
          ttlSec = Math.floor(parsed);
        }
        let portArg;
        if (args.port !== undefined && args.port !== null) {
          const parsed = Number(args.port);
          if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
            audit.summary = "invalid port";
            return finishErr("Invalid argument 'port': must be an integer between 1 and 65535.");
          }
          portArg = parsed;
        }

        let target;
        try {
          target = resolveActiveTarget({
            mode: modeArg === "auto" ? undefined : modeArg,
            profile: args.profile,
            host: args.host,
            port: portArg,
            ttl_sec: ttlSec,
          });
        } catch (err) {
          return finishErr(err instanceof Error ? err.message : String(err));
        }

        let lanStartInfo = null;
        if (target.mode === "lan") {
          const started = await startLocalLan({
            host: (typeof args.host === "string" && args.host.trim()) || target.host || "auto",
            port: portArg ?? target.port ?? 19443,
            inviteTtlSec: ttlSec ?? target.inviteTtlSec ?? 900,
          });
          if (!started.ok) {
            audit.summary = "start local LAN relay failed";
            return finishErr(started.error || "启动本地局域网中转失败。");
          }
          lanStartInfo = started;
          target = {
            ...target,
            relayUrl: started.localUrl,
            localUrl: started.localUrl,
            publicUrl: started.publicUrl,
            adminToken: started.adminToken,
            host: started.host,
            port: started.port,
            runtimeAlive: true,
          };
        } else if (!target.relayUrl || !target.adminToken) {
          audit.summary = "server profile missing";
          return finishErr(
            '尚未配置自备服务器 Profile。请先使用 CLI 或本地 Web 控制台添加服务器配置，或改用 remote_start_assist(mode="lan") 启动局域网直连。'
          );
        }

        activeSecret = target.adminToken;
        const effectiveTtl = ttlSec ?? target.inviteTtlSec ?? 900;
        audit.summary = `start_assist mode=${target.mode} url=${target.publicUrl || target.relayUrl}`;

        const res = await relayRequest(
          target,
          "POST",
          "api/invites",
          { ttl_sec: effectiveTtl },
          20_000
        );
        if (res.status < 200 || res.status >= 300 || !res.json?.ok) {
          return finishErr(`签发协助链接失败：${formatHttpError(res)}`);
        }

        const inv = res.json;
        const ttlMin = Math.max(1, Math.round((inv.ttl_sec || effectiveTtl) / 60));
        const lines = [
          `远程协助已就绪（模式：${target.mode === "lan" ? "局域网 / 虚拟局域网直连" : `自备服务器 (${target.profileName || "env"})`}）`,
          `服务地址：${target.publicUrl || target.relayUrl}`,
          `有效期：${inv.ttl_sec || effectiveTtl} 秒（约 ${ttlMin} 分钟，截止 ${inv.expires_at || ""}）`,
          "",
          "=== 可直接转发给对方的协助信息 ===",
          `请用浏览器打开这个链接并按页面提示操作（一次性有效，约 ${ttlMin} 分钟内有效）：`,
          `${inv.web_url}`,
          "",
          `Windows PowerShell 一行命令：`,
          `${inv.ps_cmd}`,
          "",
          `macOS / Linux 终端一行命令：`,
          `${inv.sh_cmd}`,
        ];

        if (target.mode === "lan" && lanStartInfo) {
          lines.push(
            "",
            `=== 局域网 / Tailscale 提示 ===`,
            `- 本地中转 PID=${lanStartInfo.pid}，监听端口 ${lanStartInfo.port}（当前选用出口 IP：${lanStartInfo.host}）。`
          );
          if (Array.isArray(lanStartInfo.candidates) && lanStartInfo.candidates.length > 1) {
            const alt = lanStartInfo.candidates
              .slice(0, 6)
              .map((c) => c.label || `${c.ip} (${c.category})`)
              .join("；");
            lines.push(`- 探测到的其他可选本机地址：${alt}`);
          }
          if (process.platform === "win32" || isPrivateHost(lanStartInfo.host)) {
            lines.push(
              `- 若对方同局域网无法打开链接，请确认双方未开启路由器 AP 隔离，并在 Windows 防火墙放行 TCP ${lanStartInfo.port}（可管理员运行 scripts/lan-firewall.ps1 -Action Allow -Port ${lanStartInfo.port}）。`
            );
          }
        }

        lines.push(
          "",
          "下一步：发送链接后可调用 remote_wait_for_connection 等待对方上线，连上后即可直接体检排障。"
        );

        return finishOk(lines.join("\n"));
      }

      case "remote_wait_for_connection": {
        let timeoutSec = 120;
        if (args.timeout_sec !== undefined && args.timeout_sec !== null) {
          const parsed = Number(args.timeout_sec);
          if (!Number.isFinite(parsed) || parsed < 1 || parsed > 300) {
            audit.summary = "invalid timeout_sec";
            return finishErr("Invalid argument 'timeout_sec': must be an integer between 1 and 300.");
          }
          timeoutSec = Math.floor(parsed);
        }

        const resolvedTarget = resolveTargetOrError({ profile: args.profile });
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;
        audit.summary = `wait_for_connection (timeout=${timeoutSec}s)`;

        const waitRes = await waitForAgentConnection(target.relayUrl, target.adminToken, {
          proxy: target.proxy || "",
          timeoutSec,
        });

        if (waitRes.error) {
          return finishErr(`等待对方连接失败：${waitRes.error}`);
        }
        if (waitRes.connected && waitRes.session) {
          const s = waitRes.session;
          if (s.code) {
            sessionMetaCache.set(String(s.code), {
              hostname: s.hostname ?? null,
              user: s.user ?? null,
            });
            audit.code = String(s.code);
            audit.hostname = s.hostname ?? null;
            audit.user = s.user ?? null;
          }
          return finishOk(
            JSON.stringify(
              {
                status: "connected",
                connected: true,
                timed_out: false,
                session: s,
              },
              null,
              2
            )
          );
        }

        return finishOk(
          JSON.stringify(
            {
              status: "timeout",
              connected: false,
              timed_out: true,
              waited_sec: timeoutSec,
              hint: "在等待时间内对方暂未连入，请确认对方已运行协助链接或命令，然后可再次调用 remote_wait_for_connection。",
            },
            null,
            2
          ),
          { status: "timeout" }
        );
      }

      case "remote_assist_status": {
        audit.summary = "assist status";
        const cfg = loadConfig();
        const target = resolveActiveTarget();
        activeSecret = target.adminToken;
        const [lanCandidates, lanStatus] = await Promise.all([
          detectLanCandidates(),
          getLocalLanStatus(),
        ]);

        let sessions = [];
        let relayReachable = false;
        let relayError = null;

        if (target.relayUrl && target.adminToken) {
          try {
            const fetched = await fetchSessionsList(target, 5000);
            if (fetched.ok) {
              relayReachable = true;
              sessions = fetched.sessions;
            } else {
              relayError = fetched.error;
            }
          } catch (err) {
            relayError = err instanceof Error ? err.message : String(err);
          }
        }

        const report = {
          active_profile: cfg.active_profile,
          target: sanitizeTargetForOutput(target),
          profiles: sanitizeProfilesForOutput(cfg.profiles),
          lan_candidates: lanCandidates,
          local_lan_relay: lanStatus,
          relay_reachable: relayReachable,
          relay_error: relayError,
          sessions,
          environment: {
            node: detectNode(),
            python: detectPython(),
            paths: getPaths(),
          },
        };
        return finishOk(JSON.stringify(report, null, 2));
      }

      case "remote_disconnect_session": {
        const resolvedTarget = resolveTargetOrError({ profile: args.profile });
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        let code = "";
        if (args.code !== undefined && args.code !== null) {
          if (typeof args.code !== "string") {
            return finishErr("Invalid argument 'code': must be a string.");
          }
          code = args.code.trim();
        }

        if (!code) {
          const fetched = await fetchSessionsList(target, 15_000);
          if (!fetched.ok) return finishErr(fetched.error);
          if (fetched.sessions.length === 0) {
            audit.summary = "disconnect (0 active sessions)";
            return finishOk("当前没有在线或重连中的远程会话，无需断开。");
          }
          const latest = pickLatestSession(fetched.sessions);
          code = String(latest?.code || "").trim();
          audit.hostname = latest?.hostname ?? null;
          audit.user = latest?.user ?? null;
        }

        audit.code = code;
        audit.summary = `disconnect session ${code}`;
        const res = await relayRequest(
          target,
          "DELETE",
          `api/sessions/${encodeURIComponent(code)}`,
          undefined,
          15_000
        );
        if (res.status < 200 || res.status >= 300) {
          return finishErr(formatHttpError(res, code));
        }
        sessionMetaCache.delete(code);
        return finishOk(`Disconnected remote session ${code}.`);
      }

      case "remote_stop_local_assist": {
        audit.summary = "stop local LAN assist";
        const runtime = loadRuntimeState();
        const disconnectedSessions = [];

        if (runtime && runtime.localUrl && runtime.adminToken) {
          activeSecret = runtime.adminToken;
          try {
            const target = {
              relayUrl: runtime.localUrl,
              adminToken: runtime.adminToken,
              proxy: "",
            };
            const fetched = await fetchSessionsList(target, 3000);
            if (fetched.ok && fetched.sessions.length > 0) {
              for (const s of fetched.sessions) {
                if (!s?.code) continue;
                const delRes = await relayRequest(
                  target,
                  "DELETE",
                  `api/sessions/${encodeURIComponent(s.code)}`,
                  undefined,
                  3000
                ).catch(() => null);
                if (delRes && delRes.status >= 200 && delRes.status < 300) {
                  disconnectedSessions.push(String(s.code));
                  sessionMetaCache.delete(String(s.code));
                }
              }
            }
          } catch {
            // best effort before shutting down local relay
          }
        }

        const stopped = await stopLocalLan();
        audit.summary = `stop local LAN assist (stopped=${stopped.stopped}, pid=${stopped.pid ?? "none"})`;
        return finishOk(
          JSON.stringify(
            {
              ok: true,
              stopped: stopped.stopped,
              pid: stopped.pid,
              disconnected_sessions: disconnectedSessions,
              message: stopped.stopped
                ? `已停止本地局域网中转进程 (PID ${stopped.pid})，释放端口与内存。`
                : "本地局域网中转当前未运行，已清理残留状态。",
            },
            null,
            2
          )
        );
      }

      case "remote_list_sessions": {
        audit.summary = "list active sessions";
        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const fetched = await fetchSessionsList(target);
        if (!fetched.ok) return finishErr(fetched.error);
        const { sessions } = fetched;
        audit.summary = `list active sessions (${sessions.length})`;
        if (sessions.length === 0) {
          return finishOk("Active remote sessions (0): none connected.");
        }
        return finishOk(`Active remote sessions (${sessions.length}):\n${formatSessionsList(sessions)}`);
      }

      case "remote_system_info": {
        audit.summary = "system_info";
        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const result = await invokeRemote(target, resolved.code, "system_info", {}, 20, 25_000);
        if (!result.ok) return finishErr(result.error);
        if (result.data?.hostname) {
          audit.hostname = result.data.hostname;
          audit.user = result.data.user ?? audit.user;
          sessionMetaCache.set(resolved.code, {
            hostname: audit.hostname,
            user: audit.user,
          });
        }
        return finishOk(JSON.stringify(result.data, null, 2));
      }

      case "remote_quick_diagnose": {
        const probeArgs = {};
        if (args.event_count !== undefined && args.event_count !== null) {
          const parsed = Number(args.event_count);
          if (!Number.isFinite(parsed) || parsed <= 0) {
            audit.summary = "invalid event_count";
            return finishErr("Invalid argument 'event_count': must be a positive integer (1-30).");
          }
          probeArgs.event_count = Math.min(30, Math.max(1, Math.floor(parsed)));
        }
        audit.summary = `quick_diagnose (event_count=${probeArgs.event_count ?? 10})`;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const result = await invokeRemote(target, resolved.code, "quick_diagnose", probeArgs, 40, 45_000);
        if (!result.ok) return finishErr(result.error);
        if (result.data?.hostname) {
          audit.hostname = result.data.hostname;
          audit.user = result.data.user ?? audit.user;
          sessionMetaCache.set(resolved.code, {
            hostname: audit.hostname,
            user: audit.user,
          });
        }
        return finishOk(JSON.stringify(result.data, null, 2));
      }

      case "remote_run_command": {
        const cmdCheck = requireNonEmptyString(args, "command");
        if (!cmdCheck.ok) {
          audit.summary = "invalid command";
          return finishErr(cmdCheck.error);
        }

        const command = cmdCheck.value;
        audit.summary = command;

        let waitSec = 25;
        const rawWait =
          args.wait_sec !== undefined && args.wait_sec !== null
            ? args.wait_sec
            : args.timeout_sec;
        if (rawWait !== undefined && rawWait !== null) {
          const parsed = Number(rawWait);
          if (!Number.isFinite(parsed) || parsed <= 0) {
            return finishErr("Invalid argument 'wait_sec': must be a positive number.");
          }
          waitSec = Math.min(55, Math.max(1, Math.floor(parsed)));
        }

        let maxDurationSec = 1800;
        if (args.max_duration_sec !== undefined && args.max_duration_sec !== null) {
          const parsed = Number(args.max_duration_sec);
          if (!Number.isFinite(parsed) || parsed <= 0) {
            return finishErr("Invalid argument 'max_duration_sec': must be a positive number.");
          }
          maxDurationSec = Math.min(7200, Math.max(5, Math.floor(parsed)));
        }

        const probeArgs = {
          command,
          wait_sec: waitSec,
          max_duration_sec: maxDurationSec,
        };
        if (args.cwd !== undefined && args.cwd !== null) {
          if (typeof args.cwd !== "string") {
            return finishErr("Invalid argument 'cwd': must be a string.");
          }
          if (args.cwd.trim().length > 0) {
            probeArgs.cwd = args.cwd;
          }
        }

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const relayTimeoutSec = Math.min(75, Math.max(10, waitSec + 15));
        const result = await invokeRemote(
          target,
          resolved.code,
          "run_command",
          probeArgs,
          relayTimeoutSec,
          80_000
        );
        if (!result.ok) return finishErr(result.error);

        const formatted = formatCommandOutput(result.data || {});
        return finishOk(formatted.text, {
          status: formatted.auditStatus,
          exit_code: formatted.exitCode,
          job_id: formatted.jobId,
        });
      }

      case "remote_job_status": {
        const jobCheck = requireNonEmptyString(args, "job_id");
        if (!jobCheck.ok) {
          audit.summary = "invalid job_id";
          return finishErr(jobCheck.error);
        }
        const jobId = jobCheck.value.trim();
        audit.summary = `job_status ${jobId}`;
        audit.job_id = jobId;

        const probeArgs = { job_id: jobId };
        if (args.tail_bytes !== undefined && args.tail_bytes !== null) {
          const parsed = Number(args.tail_bytes);
          if (!Number.isFinite(parsed) || parsed <= 0) {
            return finishErr("Invalid argument 'tail_bytes': must be a positive integer.");
          }
          probeArgs.tail_bytes = Math.min(262144, Math.max(1, Math.floor(parsed)));
        }

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const result = await invokeRemote(target, resolved.code, "job_status", probeArgs, 20, 25_000);
        if (!result.ok) return finishErr(result.error);

        const formatted = formatCommandOutput(result.data || {}, jobId);
        return finishOk(formatted.text, {
          status: formatted.auditStatus,
          exit_code: formatted.exitCode,
          job_id: formatted.jobId,
        });
      }

      case "remote_job_cancel": {
        const jobCheck = requireNonEmptyString(args, "job_id");
        if (!jobCheck.ok) {
          audit.summary = "invalid job_id";
          return finishErr(jobCheck.error);
        }
        const jobId = jobCheck.value.trim();
        audit.summary = `job_cancel ${jobId}`;
        audit.job_id = jobId;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const result = await invokeRemote(
          target,
          resolved.code,
          "job_cancel",
          { job_id: jobId },
          20,
          25_000
        );
        if (!result.ok) return finishErr(result.error);

        const d = result.data || {};
        const finalStatus = d.status ?? "cancelled";
        const cancelled = d.cancelled !== undefined ? Boolean(d.cancelled) : true;
        return finishOk(`status: ${finalStatus}\njob_id: ${d.job_id ?? jobId}\ncancelled: ${cancelled}`, {
          status: finalStatus,
          job_id: d.job_id ?? jobId,
        });
      }

      case "remote_read_file": {
        const pathCheck = requireNonEmptyString(args, "path");
        if (!pathCheck.ok) {
          audit.summary = "invalid path";
          return finishErr(pathCheck.error);
        }
        audit.summary = `read ${pathCheck.value}`;

        const probeArgs = { path: pathCheck.value };
        if (args.max_bytes !== undefined && args.max_bytes !== null) {
          const parsed = Number(args.max_bytes);
          if (!Number.isFinite(parsed) || parsed <= 0) {
            return finishErr("Invalid argument 'max_bytes': must be a positive integer.");
          }
          probeArgs.max_bytes = Math.min(524288, Math.max(1, Math.floor(parsed)));
        }

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const result = await invokeRemote(target, resolved.code, "read_file", probeArgs, 30, 35_000);
        if (!result.ok) return finishErr(result.error);

        const d = result.data || {};
        const meta = `path: ${pathCheck.value} | size: ${d.size ?? "unknown"} bytes | truncated: ${Boolean(d.truncated)}`;
        const content = typeof d.content === "string" ? d.content : "";
        return finishOk(`${meta}\n---\n${content}`);
      }

      case "remote_write_file": {
        const pathCheck = requireNonEmptyString(args, "path");
        if (!pathCheck.ok) {
          audit.summary = "invalid path";
          return finishErr(pathCheck.error);
        }
        if (typeof args.content !== "string") {
          audit.summary = `write ${pathCheck.value}`;
          return finishErr("Invalid argument 'content': must be a string.");
        }
        const byteLen = Buffer.byteLength(args.content, "utf8");
        audit.summary = `write ${pathCheck.value} (${byteLen} bytes)`;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const probeArgs = { path: pathCheck.value, content: args.content };
        const result = await invokeRemote(target, resolved.code, "write_file", probeArgs, 30, 35_000);
        if (!result.ok) return finishErr(result.error);

        const d = result.data || {};
        return finishOk(`Wrote ${d.bytes_written ?? byteLen} bytes to ${d.path ?? pathCheck.value}`);
      }

      case "remote_edit_file": {
        const pathCheck = requireNonEmptyString(args, "path");
        if (!pathCheck.ok) {
          audit.summary = "invalid path";
          return finishErr(pathCheck.error);
        }
        if (typeof args.old_text !== "string" || args.old_text.length === 0) {
          audit.summary = `edit ${pathCheck.value}`;
          return finishErr("Invalid argument 'old_text': must be a non-empty string.");
        }
        if (typeof args.new_text !== "string") {
          audit.summary = `edit ${pathCheck.value}`;
          return finishErr("Invalid argument 'new_text': must be a string.");
        }
        if (args.replace_all !== undefined && typeof args.replace_all !== "boolean") {
          audit.summary = `edit ${pathCheck.value}`;
          return finishErr("Invalid argument 'replace_all': must be a boolean.");
        }
        if (args.backup !== undefined && typeof args.backup !== "boolean") {
          audit.summary = `edit ${pathCheck.value}`;
          return finishErr("Invalid argument 'backup': must be a boolean.");
        }

        const replaceAll = Boolean(args.replace_all ?? false);
        const backup = args.backup === undefined ? true : Boolean(args.backup);
        audit.summary = `edit ${pathCheck.value} (replace_all=${replaceAll}, backup=${backup})`;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const probeArgs = {
          path: pathCheck.value,
          old_text: args.old_text,
          new_text: args.new_text,
          replace_all: replaceAll,
          backup,
        };
        const result = await invokeRemote(target, resolved.code, "edit_file", probeArgs, 30, 35_000);
        if (!result.ok) return finishErr(result.error);

        const d = result.data || {};
        const lines = [
          `Edited ${d.path ?? pathCheck.value}`,
          `replacements: ${d.replacements ?? 1}`,
          `bytes_written: ${d.bytes_written ?? "unknown"}`,
          `backup_path: ${d.backup_path || "(none)"}`,
        ];
        return finishOk(lines.join("\n"));
      }

      case "remote_list_dir": {
        const pathCheck = requireNonEmptyString(args, "path");
        if (!pathCheck.ok) {
          audit.summary = "invalid path";
          return finishErr(pathCheck.error);
        }
        audit.summary = `list_dir ${pathCheck.value}`;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        const result = await invokeRemote(
          target,
          resolved.code,
          "list_dir",
          { path: pathCheck.value },
          30,
          35_000
        );
        if (!result.ok) return finishErr(result.error);

        const entries = Array.isArray(result.data?.entries) ? result.data.entries : [];
        if (entries.length === 0) {
          return finishOk(`Directory ${pathCheck.value} is empty (0 entries).`);
        }
        const lines = [`Directory ${pathCheck.value} (${entries.length} entries):`];
        for (const e of entries) {
          const kind = e.is_dir ? "[DIR] " : "[FILE]";
          const sizeStr = e.is_dir ? "-" : `${e.size ?? 0}B`;
          lines.push(`${kind} ${String(sizeStr).padStart(10)}  ${e.name ?? ""}`);
        }
        return finishOk(lines.join("\n"));
      }

      case "remote_upload_file": {
        const localCheck = requireNonEmptyString(args, "local_path");
        if (!localCheck.ok) {
          audit.summary = "invalid local_path";
          return finishErr(localCheck.error);
        }
        const remoteCheck = requireNonEmptyString(args, "remote_path");
        if (!remoteCheck.ok) {
          audit.summary = "invalid remote_path";
          return finishErr(remoteCheck.error);
        }

        const localPath = path.resolve(localCheck.value);
        const remotePath = remoteCheck.value;
        audit.summary = `upload ${localPath} -> ${remotePath}`;

        let stat;
        try {
          stat = fs.statSync(localPath);
        } catch (err) {
          return finishErr(`Cannot access local file '${localPath}': ${err.message}`);
        }
        if (!stat.isFile()) {
          return finishErr(`Local path '${localPath}' is not a regular file.`);
        }
        const totalSize = stat.size;
        if (totalSize > MAX_TRANSFER_BYTES) {
          return finishErr(
            `Local file '${localPath}' is ${totalSize} bytes, exceeding the 20 MiB (${MAX_TRANSFER_BYTES} bytes) transfer limit.`
          );
        }

        const expectedSha256 = computeFileSha256(localPath);
        audit.summary = `upload ${localPath} -> ${remotePath} (${totalSize} bytes, sha256=${expectedSha256.slice(0, 12)})`;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        let chunkCount = 0;
        let finalRemoteSha = null;

        if (totalSize === 0) {
          const res = await invokeRemote(
            target,
            resolved.code,
            "file_write_chunk",
            {
              path: remotePath,
              offset: 0,
              data_b64: "",
              truncate: true,
              final: true,
              expected_sha256: expectedSha256,
            },
            45,
            50_000
          );
          if (!res.ok) return finishErr(`Upload failed at offset 0: ${res.error}`);
          chunkCount = 1;
          finalRemoteSha = typeof res.data?.sha256 === "string" ? res.data.sha256.toLowerCase() : null;
        } else {
          const fd = fs.openSync(localPath, "r");
          const buf = Buffer.allocUnsafe(TRANSFER_CHUNK_BYTES);
          try {
            let offset = 0;
            while (offset < totalSize) {
              const toRead = Math.min(TRANSFER_CHUNK_BYTES, totalSize - offset);
              const bytesRead = fs.readSync(fd, buf, 0, toRead, offset);
              if (bytesRead <= 0) {
                return finishErr(`Unexpected EOF reading local file at offset ${offset}.`);
              }
              const isFirst = offset === 0;
              const isFinal = offset + bytesRead >= totalSize;
              const chunkArgs = {
                path: remotePath,
                offset,
                data_b64: buf.subarray(0, bytesRead).toString("base64"),
                truncate: isFirst,
                final: isFinal,
              };
              if (isFinal) {
                chunkArgs.expected_sha256 = expectedSha256;
              }
              const res = await invokeRemote(
                target,
                resolved.code,
                "file_write_chunk",
                chunkArgs,
                45,
                50_000
              );
              if (!res.ok) {
                return finishErr(`Upload failed at offset ${offset}: ${res.error}`);
              }
              chunkCount += 1;
              offset += bytesRead;
              if (isFinal) {
                finalRemoteSha =
                  typeof res.data?.sha256 === "string" ? res.data.sha256.toLowerCase() : null;
              }
            }
          } finally {
            fs.closeSync(fd);
          }
        }

        if (finalRemoteSha && finalRemoteSha !== expectedSha256) {
          return finishErr(
            `Upload SHA-256 verification failed: local=${expectedSha256}, remote=${finalRemoteSha}`
          );
        }

        return finishOk(
          `Uploaded ${localPath} -> ${remotePath}\nbytes: ${totalSize}\nchunks: ${chunkCount}\nsha256: ${expectedSha256}`
        );
      }

      case "remote_download_file": {
        const remoteCheck = requireNonEmptyString(args, "remote_path");
        if (!remoteCheck.ok) {
          audit.summary = "invalid remote_path";
          return finishErr(remoteCheck.error);
        }
        const remotePath = remoteCheck.value;

        let targetLocalPath;
        if (args.local_path !== undefined && args.local_path !== null) {
          if (typeof args.local_path !== "string" || args.local_path.trim().length === 0) {
            audit.summary = `download ${remotePath}`;
            return finishErr("Invalid argument 'local_path': must be a non-empty string if provided.");
          }
          targetLocalPath = path.resolve(args.local_path.trim());
        } else {
          const safeBase = sanitizeDownloadBasename(remotePath);
          const downloadsRoot = path.resolve(getDownloadsDir());
          targetLocalPath = path.resolve(downloadsRoot, safeBase);
          if (!targetLocalPath.startsWith(downloadsRoot + path.sep) && targetLocalPath !== downloadsRoot) {
            return finishErr("Resolved default download path escaped downloads directory.");
          }
        }

        audit.summary = `download ${remotePath} -> ${targetLocalPath}`;

        const resolvedTarget = resolveTargetOrError();
        if (!resolvedTarget.ok) return finishErr(resolvedTarget.error);
        const { target } = resolvedTarget;
        activeSecret = target.adminToken;

        const resolved = await resolveSessionCode(target, args.code);
        if (!resolved.ok) return finishErr(resolved.error);
        attachTarget(resolved);

        fs.mkdirSync(path.dirname(targetLocalPath), { recursive: true });
        const partPath = `${targetLocalPath}.part.${process.pid}.${Date.now()}`;
        let fd = null;
        let renamed = false;

        try {
          fd = fs.openSync(partPath, "w");
          const hasher = crypto.createHash("sha256");
          let offset = 0;
          let totalReceived = 0;
          let chunkCount = 0;
          let remoteSha256 = null;

          while (true) {
            const res = await invokeRemote(
              target,
              resolved.code,
              "file_read_chunk",
              {
                path: remotePath,
                offset,
                length: TRANSFER_CHUNK_BYTES,
              },
              45,
              50_000
            );
            if (!res.ok) {
              return finishErr(`Download failed at offset ${offset}: ${res.error}`);
            }

            const d = res.data || {};
            if (typeof d.total_size === "number" && d.total_size > MAX_TRANSFER_BYTES) {
              return finishErr(
                `Remote file '${remotePath}' is ${d.total_size} bytes, exceeding the 20 MiB (${MAX_TRANSFER_BYTES} bytes) transfer limit.`
              );
            }

            const chunkB64 = typeof d.data_b64 === "string" ? d.data_b64 : "";
            const chunkBuf = chunkB64.length > 0 ? Buffer.from(chunkB64, "base64") : Buffer.alloc(0);
            if (totalReceived + chunkBuf.length > MAX_TRANSFER_BYTES) {
              return finishErr(
                `Download exceeded the 20 MiB (${MAX_TRANSFER_BYTES} bytes) transfer limit.`
              );
            }

            if (chunkBuf.length > 0) {
              fs.writeSync(fd, chunkBuf, 0, chunkBuf.length);
              hasher.update(chunkBuf);
              totalReceived += chunkBuf.length;
              offset += chunkBuf.length;
            }
            chunkCount += 1;

            if (d.eof === true) {
              remoteSha256 = typeof d.sha256 === "string" ? d.sha256.trim().toLowerCase() : "";
              break;
            }
            if (chunkBuf.length === 0) {
              return finishErr("Remote file_read_chunk returned 0 bytes without eof=true.");
            }
          }

          fs.closeSync(fd);
          fd = null;

          const localSha256 = hasher.digest("hex");
          if (!remoteSha256) {
            return finishErr("Remote probe did not return sha256 checksum on EOF.");
          }
          if (remoteSha256 !== localSha256) {
            return finishErr(
              `Download SHA-256 verification failed: local=${localSha256}, remote=${remoteSha256}`
            );
          }

          fs.renameSync(partPath, targetLocalPath);
          renamed = true;

          audit.summary = `download ${remotePath} -> ${targetLocalPath} (${totalReceived} bytes, sha256=${localSha256.slice(0, 12)})`;
          return finishOk(
            `Downloaded ${remotePath} -> ${targetLocalPath}\nbytes: ${totalReceived}\nchunks: ${chunkCount}\nsha256: ${localSha256}`
          );
        } finally {
          if (fd !== null) {
            try {
              fs.closeSync(fd);
            } catch {
              // ignore
            }
          }
          if (!renamed) {
            try {
              if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
            } catch {
              // ignore
            }
          }
        }
      }

      default:
        return null; // Signals unknown tool (-32602)
    }
  } catch (err) {
    return finishErr(`Request failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function sendMessage(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  sendMessage({ jsonrpc: "2.0", id, error });
}

async function handleRequest(msg) {
  const { id, method, params } = msg;
  const isNotification = !Object.prototype.hasOwnProperty.call(msg, "id");

  if (typeof method !== "string") {
    if (!isNotification) {
      sendError(id, -32600, "Invalid Request: missing method");
    }
    return;
  }

  if (isNotification) {
    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return;
    }
    return;
  }

  switch (method) {
    case "initialize": {
      const clientVersion =
        params && typeof params.protocolVersion === "string" && params.protocolVersion.trim()
          ? params.protocolVersion.trim()
          : DEFAULT_PROTOCOL_VERSION;
      sendResult(id, {
        protocolVersion: clientVersion,
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
      });
      return;
    }

    case "ping": {
      sendResult(id, {});
      return;
    }

    case "tools/list": {
      sendResult(id, { tools: TOOLS });
      return;
    }

    case "tools/call": {
      const toolName = params?.name;
      if (typeof toolName !== "string" || !toolName) {
        sendError(id, -32602, "Invalid params: 'name' must be a non-empty string");
        return;
      }
      const toolResult = await executeTool(toolName, params?.arguments);
      if (toolResult === null) {
        sendError(id, -32602, `Unknown tool: ${toolName}`);
        return;
      }
      sendResult(id, toolResult);
      return;
    }

    default: {
      sendError(id, -32601, `Method not found: ${method}`);
      return;
    }
  }
}

// Stdio newline-delimited JSON-RPC 2.0 loop.
let stdinBuffer = "";
let stdinEnded = false;
let inFlight = 0;

function maybeExit() {
  if (stdinEnded && inFlight === 0) {
    process.exit(0);
  }
}

function processLine(rawLine) {
  const line = rawLine.replace(/\r$/, "").trim();
  if (!line) return;

  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    sendError(null, -32700, "Parse error");
    return;
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    sendError(null, -32600, "Invalid Request");
    return;
  }

  inFlight += 1;
  handleRequest(msg)
    .catch((err) => {
      log(`Unhandled error processing ${msg.method ?? "request"}: ${err?.stack || err}`);
      if (Object.prototype.hasOwnProperty.call(msg, "id")) {
        sendError(
          msg.id,
          -32603,
          `Internal error: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    })
    .finally(() => {
      inFlight -= 1;
      maybeExit();
    });
}

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  stdinBuffer += chunk;
  let nlIdx;
  while ((nlIdx = stdinBuffer.indexOf("\n")) !== -1) {
    const line = stdinBuffer.slice(0, nlIdx);
    stdinBuffer = stdinBuffer.slice(nlIdx + 1);
    processLine(line);
  }
});

process.stdin.on("end", () => {
  if (stdinBuffer.trim().length > 0) {
    processLine(stdinBuffer);
    stdinBuffer = "";
  }
  stdinEnded = true;
  maybeExit();
});

process.stdin.on("error", (err) => {
  log(`stdin error: ${err.message}`);
  stdinEnded = true;
  maybeExit();
});

process.stdout.on("error", (err) => {
  if (err && err.code === "EPIPE") {
    process.exit(0);
  }
  log(`stdout error: ${err.message}`);
  process.exit(1);
});

log(
  `Started v${SERVER_VERSION} (home=${getPaths().home}, audit_dir=${getAuditDir()}, downloads_dir=${getDownloadsDir()})`
);
