/**
 * Cross-platform 127.0.0.1 Local Web Console for Remote MCP Assist v3.0.
 *
 * Replaces platform-specific system tray utilities with an on-demand local web UI:
 * - Zero external CDN dependencies (fully offline-capable HTML/CSS/JS)
 * - Live /ws/admin backend connection streamed to browser via SSE (/api/events)
 * - Dynamic SVG favicon + grey/yellow/green/orange live status dot + browser desktop notifications
 * - LAN / Tailscale IP selector & self-hosted server profile manager (domain HTTPS & pure-IP HTTP)
 * - Strict token isolation: raw admin_token is NEVER exposed to browser endpoints or SSE
 *
 * Pure Node.js ESM, zero dependencies.
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

import {
  getPaths,
  loadConfig,
  loadRuntimeState,
  removeProfile,
  resolveActiveTarget,
  setActiveProfile,
  upsertProfile,
} from "./config-store.mjs";
import { detectLanCandidates, findAvailablePort, isPrivateHost } from "./network-utils.mjs";
import {
  detectNode,
  detectPython,
  getLocalLanStatus,
  startLocalLan,
  stopLocalLan,
} from "./runtime-manager.mjs";
import { connectAdminWs, relayHttpRequest } from "./ws-client.mjs";

const MAX_BODY_BYTES = 256 * 1024;

function getLocalDateStr(d = new Date()) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function getAuditDir() {
  return (process.env.REMOTE_AUDIT_DIR || "").trim() || getPaths().logsDir;
}

function sanitizeProfiles(profiles) {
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
        token_hint: p.admin_token ? "已配置" : "未配置",
      };
    }
  }
  return out;
}

function sanitizeTarget(target) {
  if (!target) return null;
  return {
    source: target.source || "config",
    mode: target.mode || "lan",
    profileName: target.profileName || null,
    publicUrl: target.publicUrl || null,
    localUrl: target.localUrl || null,
    proxy: target.proxy || "",
    host: target.host || null,
    port: target.port || null,
    inviteTtlSec: target.inviteTtlSec || 900,
    runtimeAlive: Boolean(target.runtimeAlive),
    hasToken: Boolean(target.adminToken),
  };
}

function computeStatusColor(sessions, pendingInvites) {
  const list = Array.isArray(sessions) ? sessions : [];
  if (list.some((s) => !s.status || s.status === "online")) {
    return "green";
  }
  if (list.some((s) => s.status === "reconnecting")) {
    return "orange";
  }
  if (Number(pendingInvites || 0) > 0) {
    return "yellow";
  }
  return "grey";
}

function readRecentAuditEntries(limit = 50) {
  const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
  const date = getLocalDateStr();
  const auditFile = path.join(getAuditDir(), `audit-${date}.jsonl`);
  if (!fs.existsSync(auditFile)) {
    return { date, entries: [] };
  }
  try {
    const raw = fs.readFileSync(auditFile, "utf8");
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const slice = lines.slice(-safeLimit).reverse();
    const entries = [];
    for (const line of slice) {
      try {
        entries.push(JSON.parse(line));
      } catch {
        // skip malformed line
      }
    }
    return { date, entries };
  } catch {
    return { date, entries: [] };
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(new Error("JSON body must be an object"));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", (err) => reject(err));
  });
}

function isOriginAllowed(req) {
  const origin = req.headers["origin"];
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return (
      (u.protocol === "http:" || u.protocol === "https:") &&
      (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]")
    );
  } catch {
    return false;
  }
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(body.length),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function openUrlInBrowser(url) {
  try {
    let cmd;
    let args;
    if (process.platform === "win32") {
      cmd = "cmd";
      args = ["/c", "start", "", url];
    } else if (process.platform === "darwin") {
      cmd = "open";
      args = [url];
    } else {
      cmd = "xdg-open";
      args = [url];
    }
    const child = spawn(cmd, args, {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    });
    child.unref();
  } catch {
    // non-fatal if headless environment cannot open browser
  }
}

function renderConsoleHtml() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Remote MCP Assist · 本地控制台</title>
  <link id="dynamic-favicon" rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='16' fill='%231e293b'/%3E%3Ccircle cx='32' cy='32' r='16' fill='%2394a3b8'/%3E%3C/svg%3E" />
  <style>
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-2: #f1f5f9;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;
      --danger: #dc2626;
      --danger-hover: #b91c1c;
      --success: #16a34a;
      --warn: #d97706;
      --orange: #ea580c;
      --grey: #94a3b8;
      --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
      --radius: 12px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg: #0b1120;
        --surface: #111827;
        --surface-2: #1e293b;
        --border: #283548;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --primary: #3b82f6;
        --primary-hover: #2563eb;
        --danger: #ef4444;
        --danger-hover: #dc2626;
        --shadow: 0 1px 4px rgba(0, 0, 0, 0.45);
      }
    }
    :root[data-theme="dark"] {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #283548;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --primary: #3b82f6;
      --primary-hover: #2563eb;
      --danger: #ef4444;
      --danger-hover: #dc2626;
      --shadow: 0 1px 4px rgba(0, 0, 0, 0.45);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      font-size: 14px;
      line-height: 1.5;
    }
    .wrap {
      max-width: 980px;
      margin: 0 auto;
      padding: 20px 16px 48px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 18px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .brand h1 {
      margin: 0;
      font-size: 19px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .brand small {
      display: block;
      color: var(--muted);
      font-size: 12px;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 7px 14px;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
      font-weight: 600;
      box-shadow: var(--shadow);
    }
    .dot {
      width: 11px;
      height: 11px;
      border-radius: 50%;
      display: inline-block;
      background: var(--grey);
      flex-shrink: 0;
    }
    .dot.grey { background: var(--grey); }
    .dot.yellow { background: #eab308; box-shadow: 0 0 0 4px rgba(234, 179, 8, 0.22); }
    .dot.green { background: #22c55e; box-shadow: 0 0 0 4px rgba(34, 197, 94, 0.22); }
    .dot.orange { background: #f97316; box-shadow: 0 0 0 4px rgba(249, 115, 22, 0.22); }
    .header-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 16px;
    }
    @media (min-width: 820px) {
      .grid-2 {
        display: grid;
        grid-template-columns: 1.15fr 0.85fr;
        gap: 16px;
      }
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px;
      box-shadow: var(--shadow);
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 15px;
      font-weight: 650;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-size: 13px;
      font-weight: 600;
      transition: background 0.15s ease, border-color 0.15s ease, opacity 0.15s ease;
    }
    .btn:hover:not(:disabled) { opacity: 0.92; border-color: var(--muted); }
    .btn:disabled { opacity: 0.5; }
    .btn-primary {
      background: var(--primary);
      border-color: var(--primary);
      color: #ffffff;
    }
    .btn-primary:hover:not(:disabled) { background: var(--primary-hover); border-color: var(--primary-hover); }
    .btn-danger {
      background: var(--danger);
      border-color: var(--danger);
      color: #ffffff;
    }
    .btn-danger:hover:not(:disabled) { background: var(--danger-hover); border-color: var(--danger-hover); }
    .btn-lg {
      padding: 11px 18px;
      font-size: 14px;
      width: 100%;
    }
    .btn-sm {
      padding: 5px 10px;
      font-size: 12px;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    .field {
      display: flex;
      flex-direction: column;
      gap: 4px;
      margin-bottom: 10px;
    }
    .field label {
      font-size: 12px;
      color: var(--muted);
      font-weight: 600;
    }
    input, select {
      width: 100%;
      padding: 8px 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 13px;
    }
    .tabs {
      display: flex;
      gap: 6px;
      margin-bottom: 14px;
      background: var(--surface-2);
      padding: 4px;
      border-radius: 10px;
    }
    .tab {
      flex: 1;
      border: none;
      background: transparent;
      color: var(--muted);
      padding: 7px 10px;
      border-radius: 7px;
      font-weight: 600;
      font-size: 13px;
    }
    .tab.active {
      background: var(--surface);
      color: var(--text);
      box-shadow: var(--shadow);
    }
    .code-box {
      font-family: var(--mono);
      font-size: 12px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      word-break: break-all;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-top: 6px;
    }
    .peer-meta {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 8px;
      margin: 10px 0 12px;
    }
    .kv {
      background: var(--surface-2);
      border-radius: 8px;
      padding: 8px 10px;
    }
    .kv .k { font-size: 11px; color: var(--muted); }
    .kv .v { font-size: 13px; font-weight: 600; word-break: break-all; }
    .profile-item {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 10px;
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 8px;
      background: var(--surface-2);
    }
    .profile-item.is-active {
      border-color: var(--primary);
    }
    .badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .badge.active {
      background: var(--primary);
      border-color: var(--primary);
      color: #fff;
    }
    .hint {
      font-size: 12px;
      color: var(--muted);
      margin-top: 8px;
    }
    .toast {
      position: fixed;
      right: 18px;
      bottom: 18px;
      padding: 10px 16px;
      border-radius: 10px;
      background: #0f172a;
      color: #f8fafc;
      font-size: 13px;
      font-weight: 600;
      box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25);
      opacity: 0;
      transform: translateY(10px);
      pointer-events: none;
      transition: opacity 0.2s ease, transform 0.2s ease;
      z-index: 999;
    }
    .toast.show { opacity: 1; transform: translateY(0); }
    .audit-list {
      max-height: 260px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .audit-row {
      display: grid;
      grid-template-columns: 74px 165px 52px 1fr;
      gap: 8px;
      padding: 6px 8px;
      border-radius: 6px;
      background: var(--surface-2);
      font-size: 12px;
      align-items: center;
    }
    .audit-row code { font-family: var(--mono); font-size: 11px; }
    .ok-tag { color: var(--success); font-weight: 700; }
    .err-tag { color: var(--danger); font-weight: 700; }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <div>
          <h1>Remote MCP Assist · 本地控制台</h1>
          <small id="target-subtitle">仅监听 127.0.0.1 · 按需运行 · 令牌不暴露至浏览器</small>
        </div>
      </div>
      <div class="header-actions">
        <div class="status-pill" id="status-pill">
          <span class="dot grey" id="status-dot"></span>
          <span id="status-text">未连接</span>
        </div>
        <button class="btn btn-sm" id="btn-notify" type="button">桌面通知：关</button>
        <button class="btn btn-sm" id="btn-theme" type="button">切换明暗</button>
      </div>
    </header>

    <div class="grid">
      <!-- Live Peer Status Card -->
      <section class="card" id="peer-card">
        <h2>
          <span>远程电脑状态</span>
          <span class="badge" id="ws-badge">WS: idle</span>
        </h2>
        <div id="peer-empty" class="hint">当前无远程电脑在线。点击下方「启动并复制协助链接」发给对方即可建立 1 对 1 协助连接。</div>
        <div id="peer-active" class="hidden">
          <div class="peer-meta">
            <div class="kv"><div class="k">主机名</div><div class="v" id="peer-host">-</div></div>
            <div class="kv"><div class="k">系统 / 架构</div><div class="v" id="peer-os">-</div></div>
            <div class="kv"><div class="k">用户</div><div class="v" id="peer-user">-</div></div>
            <div class="kv"><div class="k">在线时长</div><div class="v" id="peer-uptime">00:00</div></div>
          </div>
          <div class="row">
            <button class="btn btn-danger" id="btn-disconnect" type="button">断开当前连接</button>
            <span class="hint" id="peer-cwd" style="margin:0;"></span>
          </div>
        </div>
      </section>

      <div class="grid-2">
        <!-- Mode & Profile Switcher -->
        <section class="card">
          <h2>
            <span>联网模式与配置</span>
            <span class="badge active" id="active-profile-badge">lan</span>
          </h2>
          <div class="tabs">
            <button class="tab active" id="tab-lan" type="button">局域网 / Tailscale 直连</button>
            <button class="tab" id="tab-server" type="button">自备服务器</button>
          </div>

          <!-- LAN Panel -->
          <div id="panel-lan">
            <div class="field">
              <label for="lan-ip-select">本机监听出口 IP（自动识别局域网与 Tailscale / ZeroTier）</label>
              <select id="lan-ip-select"></select>
            </div>
            <div class="row" style="align-items:flex-end;">
              <div class="field" style="flex:1; min-width:120px;">
                <label for="lan-port-input">监听端口</label>
                <input id="lan-port-input" type="number" min="1" max="65535" value="19443" />
              </div>
              <div class="field" style="flex:1; min-width:120px;">
                <label>本地中转状态</label>
                <div id="lan-status-text" style="padding:8px 2px; font-weight:600;">未运行</div>
              </div>
            </div>
            <div class="row" style="margin-top:6px;">
              <button class="btn" id="btn-lan-start" type="button">启动本地中转</button>
              <button class="btn btn-danger" id="btn-lan-stop" type="button">停止本地中转</button>
            </div>
            <p class="hint">
              同 Wi-Fi / 内网直接选物理局域网 IP；无服务器跨公网时，双方装 Tailscale / ZeroTier 后选虚拟局域网 IP 即可直连。Windows 局域网首次放行可管理员运行 <code>scripts/lan-firewall.ps1 -Action Allow</code>。
            </p>
          </div>

          <!-- Server Profiles Panel -->
          <div id="panel-server" class="hidden">
            <div id="server-profiles-list"></div>
            <form id="profile-form" style="margin-top:12px; padding-top:12px; border-top:1px solid var(--border);">
              <div style="font-weight:650; margin-bottom:8px;">新增 / 更新自备服务器（支持域名 HTTPS 与纯 IP HTTP）</div>
              <div class="row">
                <div class="field" style="flex:1; min-width:130px;">
                  <label for="pf-name">配置名称</label>
                  <input id="pf-name" placeholder="例如 my-vps" required />
                </div>
                <div class="field" style="flex:2; min-width:200px;">
                  <label for="pf-url">中转地址 (https://域名 或 http://IP:19443)</label>
                  <input id="pf-url" placeholder="https://assist.example.com 或 http://1.2.3.4:19443" required />
                </div>
              </div>
              <div class="row">
                <div class="field" style="flex:2; min-width:180px;">
                  <label for="pf-token">Admin Token（长度 >= 16，编辑现有项留空则保持不变）</label>
                  <input id="pf-token" type="password" placeholder="粘贴服务端生成的 RELAY_ADMIN_TOKEN" />
                </div>
                <div class="field" style="flex:1; min-width:140px;">
                  <label for="pf-proxy">HTTP 代理（可选）</label>
                  <input id="pf-proxy" placeholder="http://127.0.0.1:7890" />
                </div>
              </div>
              <div class="row" style="justify-content:space-between;">
                <label style="display:inline-flex; align-items:center; gap:6px; font-size:12px;">
                  <input id="pf-activate" type="checkbox" checked style="width:auto;" /> 保存后立即切换为此服务器
                </label>
                <button class="btn btn-primary btn-sm" type="submit">保存服务器配置</button>
              </div>
            </form>
          </div>
        </section>

        <!-- Primary Invite Action Card -->
        <section class="card">
          <h2>
            <span>生成并转发协助链接</span>
            <span class="badge" id="pending-badge">待连入: 0</span>
          </h2>
          <button class="btn btn-primary btn-lg" id="btn-start-invite" type="button">
            启动并复制协助链接
          </button>
          <p class="hint" id="invite-mode-hint">当前将使用激活模式签发一次性协助链接（默认 15 分钟有效）。</p>

          <div id="invite-result" class="hidden" style="margin-top:12px;">
            <div style="font-size:12px; color:var(--muted); font-weight:600;">网页直达链接（发给对方浏览器打开）：</div>
            <div class="code-box">
              <span id="inv-web-url"></span>
              <button class="btn btn-sm" data-copy="inv-web-url" type="button">复制</button>
            </div>

            <div style="font-size:12px; color:var(--muted); font-weight:600; margin-top:10px;">Windows PowerShell 一行命令：</div>
            <div class="code-box">
              <span id="inv-ps-cmd"></span>
              <button class="btn btn-sm" data-copy="inv-ps-cmd" type="button">复制</button>
            </div>

            <div style="font-size:12px; color:var(--muted); font-weight:600; margin-top:10px;">macOS / Linux 终端一行命令：</div>
            <div class="code-box">
              <span id="inv-sh-cmd"></span>
              <button class="btn btn-sm" data-copy="inv-sh-cmd" type="button">复制</button>
            </div>

            <div class="row" style="margin-top:10px; justify-content:space-between;">
              <span class="hint" id="inv-exp" style="margin:0;"></span>
              <button class="btn btn-sm" id="btn-copy-share" type="button">复制完整话术</button>
            </div>
          </div>
        </section>
      </div>

      <!-- Audit Log -->
      <section class="card">
        <h2>
          <span>今日脱敏操作记录</span>
          <button class="btn btn-sm" id="btn-refresh-audit" type="button">刷新</button>
        </h2>
        <div id="audit-empty" class="hint">今日暂无远程操作记录。</div>
        <div id="audit-list" class="audit-list"></div>
      </section>
    </div>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    (function () {
      let state = null;
      let notifyEnabled = localStorage.getItem("rma_notify") === "1";
      let currentTab = "lan";
      let lastShareText = "";
      let prevConnectedCode = null;

      const $ = (id) => document.getElementById(id);

      function showToast(msg) {
        const el = $("toast");
        el.textContent = msg;
        el.classList.add("show");
        clearTimeout(el._t);
        el._t = setTimeout(() => el.classList.remove("show"), 2600);
      }

      async function copyText(text) {
        if (!text) return false;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
            return true;
          }
        } catch {}
        try {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.focus();
          ta.select();
          const ok = document.execCommand("copy");
          document.body.removeChild(ta);
          return ok;
        } catch {
          return false;
        }
      }

      function updateFavicon(color) {
        const map = {
          grey: "%2394a3b8",
          yellow: "%23eab308",
          green: "%2322c55e",
          orange: "%23f97316",
        };
        const fill = map[color] || map.grey;
        const svg = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='16' fill='%231e293b'/%3E%3Ccircle cx='32' cy='32' r='16' fill='" + fill + "'/%3E%3C/svg%3E";
        $("dynamic-favicon").setAttribute("href", svg);
      }

      function formatDuration(isoStr) {
        const ts = Date.parse(isoStr || "");
        if (Number.isNaN(ts)) return "00:00";
        const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
        const h = Math.floor(sec / 3600);
        const m = Math.floor((sec % 3600) / 60);
        const s = sec % 60;
        const mm = String(m).padStart(2, "0");
        const ss = String(s).padStart(2, "0");
        return h > 0 ? String(h).padStart(2, "0") + ":" + mm + ":" + ss : mm + ":" + ss;
      }

      function sendNotification(title, body) {
        if (!notifyEnabled || typeof Notification === "undefined") return;
        if (Notification.permission === "granted") {
          try { new Notification(title, { body }); } catch {}
        }
      }

      function updateNotifyBtn() {
        $("btn-notify").textContent = "桌面通知：" + (notifyEnabled ? "开" : "关");
      }

      function switchTab(tab) {
        currentTab = tab;
        $("tab-lan").classList.toggle("active", tab === "lan");
        $("tab-server").classList.toggle("active", tab === "server");
        $("panel-lan").classList.toggle("hidden", tab !== "lan");
        $("panel-server").classList.toggle("hidden", tab !== "server");
      }

      async function apiFetch(url, options) {
        const res = await fetch(url, {
          headers: { "Content-Type": "application/json" },
          ...options,
        });
        const data = await res.json().catch(() => ({ ok: false, error: "响应解析失败" }));
        if (!res.ok || data.ok === false) {
          throw new Error(data.error || "请求失败 (" + res.status + ")");
        }
        return data;
      }

      function renderState(nextState) {
        if (!nextState) return;
        state = nextState;

        const color = state.statusColor || "grey";
        const dot = $("status-dot");
        dot.className = "dot " + color;
        updateFavicon(color);

        const sessions = Array.isArray(state.sessions) ? state.sessions : [];
        const online = sessions.find((s) => !s.status || s.status === "online");
        const reconnecting = sessions.find((s) => s.status === "reconnecting");
        const activeSess = online || reconnecting || null;

        if (online) {
          $("status-text").textContent = "已连上 · " + (online.hostname || online.code);
          document.title = "🟢 已连上 " + (online.hostname || "") + " · Remote MCP Assist";
        } else if (reconnecting) {
          $("status-text").textContent = "重连中 · " + (reconnecting.hostname || reconnecting.code);
          document.title = "🟠 重连中 · Remote MCP Assist";
        } else if ((state.pendingInvites || 0) > 0) {
          $("status-text").textContent = "等待对方连入";
          document.title = "🟡 等待对方连入 · Remote MCP Assist";
        } else {
          $("status-text").textContent = "未连接";
          document.title = "⚪ 未连接 · Remote MCP Assist";
        }

        $("ws-badge").textContent = "WS: " + (state.wsStatus || "idle");
        $("pending-badge").textContent = "待连入: " + (state.pendingInvites || 0);
        $("active-profile-badge").textContent = state.activeProfile || "lan";

        const target = state.target || {};
        $("target-subtitle").textContent =
          target.mode === "lan"
            ? "当前模式：局域网 / Tailscale 直连" + (target.publicUrl ? " (" + target.publicUrl + ")" : "（本地中转未启动）")
            : "当前模式：自备服务器 · " + (target.profileName || "env") + " (" + (target.publicUrl || "未配置") + ")";

        // Peer card
        if (activeSess) {
          $("peer-empty").classList.add("hidden");
          $("peer-active").classList.remove("hidden");
          $("peer-host").textContent = activeSess.hostname || "-";
          $("peer-os").textContent = (activeSess.os || "-") + " / " + (activeSess.arch || "-");
          $("peer-user").textContent = activeSess.user || "-";
          $("peer-uptime").textContent = formatDuration(activeSess.connected_at);
          $("peer-cwd").textContent = activeSess.cwd ? "工作目录：" + activeSess.cwd : "";
        } else {
          $("peer-empty").classList.remove("hidden");
          $("peer-active").classList.add("hidden");
        }

        // LAN dropdown
        const sel = $("lan-ip-select");
        const prevVal = sel.value;
        const cands = (state.lanCandidates && state.lanCandidates.candidates) || [];
        const lanProfile = (state.profiles && state.profiles.lan) || {};
        sel.innerHTML = "";
        const autoOpt = document.createElement("option");
        autoOpt.value = "auto";
        autoOpt.textContent = "自动推荐 (" + ((state.lanCandidates && state.lanCandidates.recommended) || "127.0.0.1") + ")";
        sel.appendChild(autoOpt);
        for (const c of cands) {
          const opt = document.createElement("option");
          opt.value = c.ip;
          opt.textContent = c.label || (c.ip + " (" + c.iface + ")");
          sel.appendChild(opt);
        }
        const desiredSel = prevVal || (state.lanStatus && state.lanStatus.running && state.lanStatus.host) || lanProfile.host || "auto";
        if (Array.from(sel.options).some((o) => o.value === desiredSel)) {
          sel.value = desiredSel;
        }
        if (document.activeElement !== $("lan-port-input")) {
          $("lan-port-input").value = (state.lanStatus && state.lanStatus.port) || lanProfile.port || 19443;
        }

        const ls = state.lanStatus || {};
        $("lan-status-text").textContent = ls.running
          ? (ls.healthy ? "运行中 (PID " + ls.pid + " · :" + ls.port + ")" : "启动中 / 异常")
          : "未运行";
        $("btn-lan-stop").disabled = !ls.running;

        // Server profiles list
        const listEl = $("server-profiles-list");
        listEl.innerHTML = "";
        const serverEntries = Object.entries(state.profiles || {}).filter(([, v]) => v && v.mode === "server");
        if (serverEntries.length === 0) {
          const empty = document.createElement("div");
          empty.className = "hint";
          empty.textContent = "尚未保存自备服务器配置。可在下方表单新增（支持域名 HTTPS 与纯 IP HTTP）。";
          listEl.appendChild(empty);
        } else {
          for (const [name, p] of serverEntries) {
            const isActive = state.activeProfile === name;
            const row = document.createElement("div");
            row.className = "profile-item" + (isActive ? " is-active" : "");

            const info = document.createElement("div");
            const title = document.createElement("div");
            title.style.fontWeight = "650";
            title.textContent = name + (isActive ? "（当前激活）" : "");
            const sub = document.createElement("div");
            sub.className = "hint";
            sub.style.margin = "2px 0 0";
            sub.textContent = p.relay_url + " · Token " + (p.token_hint || "已配置") + (p.proxy ? " · 代理 " + p.proxy : "");
            info.appendChild(title);
            info.appendChild(sub);

            const acts = document.createElement("div");
            acts.className = "row";
            if (!isActive) {
              const useBtn = document.createElement("button");
              useBtn.className = "btn btn-sm btn-primary";
              useBtn.type = "button";
              useBtn.textContent = "切换使用";
              useBtn.onclick = async () => {
                try {
                  await apiFetch("/api/profiles/activate", { method: "POST", body: JSON.stringify({ name }) });
                  showToast("已切换到服务器：" + name);
                } catch (e) { showToast(e.message); }
              };
              acts.appendChild(useBtn);
            }
            const editBtn = document.createElement("button");
            editBtn.className = "btn btn-sm";
            editBtn.type = "button";
            editBtn.textContent = "编辑";
            editBtn.onclick = () => {
              $("pf-name").value = name;
              $("pf-url").value = p.relay_url || "";
              $("pf-token").value = "";
              $("pf-proxy").value = p.proxy || "";
              $("pf-activate").checked = isActive;
              $("pf-name").focus();
            };
            acts.appendChild(editBtn);

            const delBtn = document.createElement("button");
            delBtn.className = "btn btn-sm btn-danger";
            delBtn.type = "button";
            delBtn.textContent = "删除";
            delBtn.onclick = async () => {
              try {
                await apiFetch("/api/profiles/" + encodeURIComponent(name), { method: "DELETE" });
                showToast("已删除配置：" + name);
              } catch (e) { showToast(e.message); }
            };
            acts.appendChild(delBtn);

            row.appendChild(info);
            row.appendChild(acts);
            listEl.appendChild(row);
          }
        }

        // Last invite
        if (state.lastInvite) {
          $("invite-result").classList.remove("hidden");
          $("inv-web-url").textContent = state.lastInvite.web_url || "";
          $("inv-ps-cmd").textContent = state.lastInvite.ps_cmd || "";
          $("inv-sh-cmd").textContent = state.lastInvite.sh_cmd || "";
          $("inv-exp").textContent = "过期时间：" + (state.lastInvite.expires_at || "");
          lastShareText = state.lastInvite.share_text || state.lastInvite.web_url || "";
        }

        // Notifications on online transition
        const nextCode = online ? online.code : null;
        if (nextCode && nextCode !== prevConnectedCode) {
          sendNotification("远程电脑已连上", (online.hostname || "远程电脑") + " (" + (online.os || "") + ") 已上线，可立即开始排障。");
        } else if (!nextCode && prevConnectedCode) {
          sendNotification("远程协助已断开", "远程电脑连接已断开。");
        }
        prevConnectedCode = nextCode;
      }

      async function loadAudit() {
        try {
          const data = await apiFetch("/api/audit?limit=40");
          const list = $("audit-list");
          list.innerHTML = "";
          if (!data.entries || data.entries.length === 0) {
            $("audit-empty").classList.remove("hidden");
            return;
          }
          $("audit-empty").classList.add("hidden");
          for (const e of data.entries) {
            const row = document.createElement("div");
            row.className = "audit-row";
            const t = (e.ts || "").slice(11, 19);
            const c1 = document.createElement("span");
            c1.textContent = t;
            const c2 = document.createElement("code");
            c2.textContent = e.tool || "";
            const c3 = document.createElement("span");
            c3.className = e.ok ? "ok-tag" : "err-tag";
            c3.textContent = e.ok ? "OK" : "ERR";
            const c4 = document.createElement("span");
            c4.textContent = (e.hostname ? "[" + e.hostname + "] " : "") + (e.summary || e.error || "");
            row.append(c1, c2, c3, c4);
            list.appendChild(row);
          }
        } catch {}
      }

      // Wire events
      $("tab-lan").onclick = async () => {
        switchTab("lan");
        if (state && state.activeProfile !== "lan") {
          try {
            await apiFetch("/api/profiles/activate", { method: "POST", body: JSON.stringify({ name: "lan" }) });
            showToast("已切换到局域网 / Tailscale 模式");
          } catch (e) { showToast(e.message); }
        }
      };
      $("tab-server").onclick = () => switchTab("server");

      $("btn-theme").onclick = () => {
        const cur = document.documentElement.getAttribute("data-theme");
        const next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        localStorage.setItem("rma_theme", next);
      };
      const savedTheme = localStorage.getItem("rma_theme");
      if (savedTheme === "dark" || savedTheme === "light") {
        document.documentElement.setAttribute("data-theme", savedTheme);
      }

      updateNotifyBtn();
      $("btn-notify").onclick = async () => {
        if (!notifyEnabled) {
          if (typeof Notification !== "undefined" && Notification.permission === "default") {
            await Notification.requestPermission();
          }
          notifyEnabled = true;
        } else {
          notifyEnabled = false;
        }
        localStorage.setItem("rma_notify", notifyEnabled ? "1" : "0");
        updateNotifyBtn();
        showToast(notifyEnabled ? "已开启浏览器桌面通知" : "已关闭浏览器桌面通知");
      };

      $("btn-lan-start").onclick = async () => {
        try {
          const host = $("lan-ip-select").value || "auto";
          const port = Number($("lan-port-input").value) || 19443;
          await apiFetch("/api/lan/start", { method: "POST", body: JSON.stringify({ host, port }) });
          showToast("本地局域网中转已就绪");
        } catch (e) { showToast(e.message); }
      };

      $("btn-lan-stop").onclick = async () => {
        try {
          await apiFetch("/api/lan/stop", { method: "POST", body: "{}" });
          showToast("本地局域网中转已停止");
        } catch (e) { showToast(e.message); }
      };

      $("btn-start-invite").onclick = async () => {
        const btn = $("btn-start-invite");
        btn.disabled = true;
        try {
          const payload = {};
          if (currentTab === "lan" || (state && state.target && state.target.mode === "lan")) {
            payload.mode = "lan";
            payload.host = $("lan-ip-select").value || "auto";
            payload.port = Number($("lan-port-input").value) || 19443;
          }
          const data = await apiFetch("/api/invite", { method: "POST", body: JSON.stringify(payload) });
          const inv = data.invite || {};
          lastShareText = inv.share_text || inv.web_url || "";
          const copied = await copyText(inv.web_url || lastShareText);
          showToast(copied ? "已生成并复制协助链接，直接发给对方即可！" : "协助链接已生成，请点击下方复制按钮");
        } catch (e) {
          showToast(e.message);
        } finally {
          btn.disabled = false;
        }
      };

      $("btn-disconnect").onclick = async () => {
        try {
          await apiFetch("/api/disconnect", { method: "POST", body: "{}" });
          showToast("已断开当前远程连接");
        } catch (e) { showToast(e.message); }
      };

      $("btn-copy-share").onclick = async () => {
        const ok = await copyText(lastShareText);
        showToast(ok ? "已复制完整转发话术" : "复制失败，请手动选中复制");
      };

      document.querySelectorAll("[data-copy]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-copy");
          const ok = await copyText($(id).textContent || "");
          showToast(ok ? "已复制到剪贴板" : "复制失败");
        });
      });

      $("profile-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try {
          await apiFetch("/api/profiles", {
            method: "POST",
            body: JSON.stringify({
              name: $("pf-name").value.trim(),
              mode: "server",
              relay_url: $("pf-url").value.trim(),
              admin_token: $("pf-token").value.trim(),
              proxy: $("pf-proxy").value.trim(),
              activate: $("pf-activate").checked,
            }),
          });
          $("pf-token").value = "";
          showToast("服务器配置已保存");
        } catch (e) {
          showToast(e.message);
        }
      });

      $("btn-refresh-audit").onclick = loadAudit;

      // Live SSE stream
      function connectSse() {
        const es = new EventSource("/api/events");
        es.addEventListener("state", (ev) => {
          try {
            const parsed = JSON.parse(ev.data);
            renderState(parsed);
          } catch {}
        });
        es.addEventListener("relay", (ev) => {
          try {
            const parsed = JSON.parse(ev.data);
            if (parsed.type === "task_finished") {
              loadAudit();
            }
          } catch {}
        });
        es.onerror = () => {
          // EventSource auto-reconnects natively
        };
      }

      // Tick online duration every second
      setInterval(() => {
        if (!state || !Array.isArray(state.sessions)) return;
        const active = state.sessions.find((s) => !s.status || s.status === "online") || state.sessions[0];
        if (active && active.connected_at) {
          $("peer-uptime").textContent = formatDuration(active.connected_at);
        }
      }, 1000);

      apiFetch("/api/state").then((data) => {
        renderState(data);
        if (data.target && data.target.mode === "server") {
          switchTab("server");
        }
      }).catch(() => {});
      loadAudit();
      connectSse();
    })();
  </script>
</body>
</html>
`;
}

export async function startWebConsole({ port = 19440, openBrowser = false } = {}) {
  const actualPort = await findAvailablePort("127.0.0.1", port);
  const sseClients = new Set();

  let wsHandle = null;
  let currentWsKey = "";
  let wsStatus = "idle";
  let liveSessions = [];
  let pendingInvites = 0;
  let lastInvite = null;
  let lastEvent = null;
  let closed = false;

  const htmlBytes = Buffer.from(renderConsoleHtml(), "utf8");

  async function buildPublicState() {
    const cfg = loadConfig();
    const target = resolveActiveTarget();
    const [lanCandidates, lanStatus] = await Promise.all([
      detectLanCandidates(),
      getLocalLanStatus(),
    ]);

    return {
      ok: true,
      statusColor: computeStatusColor(liveSessions, pendingInvites),
      wsStatus,
      activeProfile: cfg.active_profile,
      target: sanitizeTarget(target),
      profiles: sanitizeProfiles(cfg.profiles),
      lanCandidates,
      lanStatus,
      sessions: liveSessions,
      pendingInvites,
      lastInvite,
      lastEvent,
      python: detectPython(),
      node: detectNode(),
    };
  }

  function pushSse(eventName, dataObj) {
    if (sseClients.size === 0) return;
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(dataObj)}\n\n`;
    for (const res of Array.from(sseClients)) {
      try {
        res.write(payload);
      } catch {
        sseClients.delete(res);
      }
    }
  }

  async function broadcastState() {
    if (closed) return;
    try {
      const st = await buildPublicState();
      pushSse("state", st);
    } catch {
      // ignore transient errors during shutdown
    }
  }

  function disconnectBackendWs() {
    if (wsHandle) {
      wsHandle.close();
      wsHandle = null;
    }
    currentWsKey = "";
    wsStatus = "idle";
  }

  function applyRelayEvent(evt) {
    if (!evt || typeof evt !== "object") return;
    const type = String(evt.type || "");
    if (typeof evt.pending_invites === "number") {
      pendingInvites = evt.pending_invites;
    }

    if (type === "snapshot") {
      liveSessions = Array.isArray(evt.sessions) ? evt.sessions : [];
      pendingInvites = Number(evt.pending_invites || 0);
    } else if (type === "agent_connected" || type === "agent_reconnected" || type === "agent_reconnecting") {
      const sess = evt.session || {
        code: evt.code,
        hostname: evt.hostname,
        os: evt.os,
        arch: evt.arch,
        user: evt.user,
        cwd: evt.cwd,
        connected_at: evt.connected_at,
        status: type === "agent_reconnecting" ? "reconnecting" : "online",
      };
      if (sess.code) {
        const idx = liveSessions.findIndex((s) => s.code === sess.code);
        if (idx >= 0) {
          liveSessions[idx] = { ...liveSessions[idx], ...sess };
        } else {
          liveSessions = [...liveSessions, sess];
        }
      }
    } else if (type === "agent_disconnected") {
      const code = evt.code || evt.session?.code;
      if (code) {
        liveSessions = liveSessions.filter((s) => s.code !== code);
      }
    }

    lastEvent = {
      type,
      code: evt.code || evt.session?.code || null,
      hostname: evt.hostname || evt.session?.hostname || null,
      reason: evt.reason_zh || evt.reason || null,
      ts: evt.server_time || new Date().toISOString(),
    };

    pushSse("relay", lastEvent);
    broadcastState();
  }

  function syncBackendWs(forceReconnect = false) {
    if (closed) return;
    let target;
    try {
      target = resolveActiveTarget();
    } catch {
      disconnectBackendWs();
      liveSessions = [];
      pendingInvites = 0;
      broadcastState();
      return;
    }

    if (!target.relayUrl || !target.adminToken) {
      disconnectBackendWs();
      liveSessions = [];
      pendingInvites = 0;
      broadcastState();
      return;
    }

    const nextKey = `${target.relayUrl}|${target.proxy || ""}|${target.adminToken.slice(0, 8)}|${target.adminToken.length}`;
    if (!forceReconnect && wsHandle && currentWsKey === nextKey) {
      return;
    }

    disconnectBackendWs();
    liveSessions = [];
    pendingInvites = 0;
    currentWsKey = nextKey;

    wsHandle = connectAdminWs(target.relayUrl, target.adminToken, {
      proxy: target.proxy || "",
      reconnect: true,
      onStatus: (status) => {
        wsStatus = status;
        broadcastState();
      },
      onEvent: (evt) => {
        applyRelayEvent(evt);
      },
      onError: () => {
        // status transition already emitted
      },
    });
  }

  const sseHeartbeat = setInterval(() => {
    for (const res of Array.from(sseClients)) {
      try {
        res.write(": keepalive\n\n");
      } catch {
        sseClients.delete(res);
      }
    }
  }, 20_000);
  sseHeartbeat.unref?.();

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || "/", `http://127.0.0.1:${actualPort}`);
      const pathname = urlObj.pathname;
      const method = (req.method || "GET").toUpperCase();

      if ((method === "POST" || method === "DELETE" || method === "PUT") && !isOriginAllowed(req)) {
        sendJson(res, 403, { ok: false, error: "Forbidden cross-origin request" });
        return;
      }

      if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Length": String(htmlBytes.length),
          "Cache-Control": "no-store",
        });
        res.end(htmlBytes);
        return;
      }

      if (method === "GET" && pathname === "/api/state") {
        syncBackendWs(false);
        const st = await buildPublicState();
        sendJson(res, 200, st);
        return;
      }

      if (method === "GET" && pathname === "/api/events") {
        syncBackendWs(false);
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
          "X-Accel-Buffering": "no",
        });
        sseClients.add(res);
        const initial = await buildPublicState();
        res.write(`event: state\ndata: ${JSON.stringify(initial)}\n\n`);
        req.on("close", () => {
          sseClients.delete(res);
        });
        return;
      }

      if (method === "GET" && pathname === "/api/audit") {
        const limit = Number(urlObj.searchParams.get("limit") || 50);
        const data = readRecentAuditEntries(limit);
        sendJson(res, 200, { ok: true, ...data });
        return;
      }

      if (method === "POST" && pathname === "/api/lan/start") {
        const body = await readJsonBody(req);
        const cfg = loadConfig();
        const lanProf = cfg.profiles.lan || {};
        const host = typeof body.host === "string" && body.host.trim() ? body.host.trim() : lanProf.host || "auto";
        const portVal = body.port !== undefined ? Number(body.port) : lanProf.port || 19443;
        const ttl = body.invite_ttl_sec ?? body.ttl_sec ?? lanProf.invite_ttl_sec ?? 900;

        upsertProfile(
          "lan",
          { mode: "lan", host, port: portVal, invite_ttl_sec: ttl },
          { activate: body.activate !== false }
        );

        const started = await startLocalLan({ host, port: portVal, inviteTtlSec: ttl });
        if (!started.ok) {
          sendJson(res, 500, { ok: false, error: started.error || "启动本地中转失败" });
          return;
        }
        syncBackendWs(true);
        await broadcastState();
        sendJson(res, 200, {
          ok: true,
          alreadyRunning: started.alreadyRunning,
          pid: started.pid,
          host: started.host,
          port: started.port,
          localUrl: started.localUrl,
          publicUrl: started.publicUrl,
          candidates: started.candidates,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/lan/stop") {
        const runtime = loadRuntimeState();
        if (runtime && runtime.localUrl && runtime.adminToken) {
          try {
            const sessRes = await relayHttpRequest({
              relayUrl: runtime.localUrl,
              adminToken: runtime.adminToken,
              method: "GET",
              apiPath: "api/sessions",
              timeoutMs: 2500,
            });
            if (sessRes.status === 200 && Array.isArray(sessRes.json?.sessions)) {
              for (const s of sessRes.json.sessions) {
                if (s && s.code) {
                  await relayHttpRequest({
                    relayUrl: runtime.localUrl,
                    adminToken: runtime.adminToken,
                    method: "DELETE",
                    apiPath: `api/sessions/${encodeURIComponent(s.code)}`,
                    timeoutMs: 2500,
                  }).catch(() => {});
                }
              }
            }
          } catch {
            // best effort
          }
        }
        disconnectBackendWs();
        const stopped = await stopLocalLan();
        liveSessions = [];
        pendingInvites = 0;
        lastInvite = null;
        await broadcastState();
        sendJson(res, 200, stopped);
        return;
      }

      if (method === "POST" && pathname === "/api/invite") {
        const body = await readJsonBody(req);
        let target = resolveActiveTarget({
          mode: body.mode,
          profile: body.profile,
          host: body.host,
          port: body.port,
          ttl_sec: body.ttl_sec,
        });

        if (target.mode === "lan") {
          const started = await startLocalLan({
            host: body.host || target.host || "auto",
            port: body.port || target.port || 19443,
            inviteTtlSec: body.ttl_sec || target.inviteTtlSec || 900,
          });
          if (!started.ok) {
            sendJson(res, 500, { ok: false, error: started.error || "启动本地中转失败" });
            return;
          }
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
          syncBackendWs(false);
        }

        if (!target.relayUrl || !target.adminToken) {
          sendJson(res, 400, { ok: false, error: "当前模式缺少可用的中转地址或令牌，请先完成配置。" });
          return;
        }

        const ttlSec = Math.max(1, Math.min(86400, Math.floor(Number(body.ttl_sec || target.inviteTtlSec || 900))));
        const invRes = await relayHttpRequest({
          relayUrl: target.relayUrl,
          adminToken: target.adminToken,
          proxy: target.proxy || "",
          method: "POST",
          apiPath: "api/invites",
          body: { ttl_sec: ttlSec },
          timeoutMs: 15_000,
        });

        if (invRes.status < 200 || invRes.status >= 300 || !invRes.json?.ok) {
          const msg = invRes.json?.error || `中转服务返回 HTTP ${invRes.status}`;
          sendJson(res, 502, { ok: false, error: `签发协助链接失败：${msg}` });
          return;
        }

        lastInvite = {
          web_url: invRes.json.web_url,
          dl_cmd_url: invRes.json.dl_cmd_url,
          ps_cmd: invRes.json.ps_cmd,
          sh_cmd: invRes.json.sh_cmd,
          share_text: invRes.json.share_text,
          expires_at: invRes.json.expires_at,
          ttl_sec: invRes.json.ttl_sec,
          is_private: isPrivateHost(new URL(invRes.json.web_url).hostname),
        };
        pendingInvites = Math.max(pendingInvites, 1);
        await broadcastState();

        sendJson(res, 200, {
          ok: true,
          invite: lastInvite,
          target: sanitizeTarget(target),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/disconnect") {
        const body = await readJsonBody(req);
        const target = resolveActiveTarget({ profile: body.profile });
        if (!target.relayUrl || !target.adminToken) {
          sendJson(res, 400, { ok: false, error: "当前没有可连接的中转服务。" });
          return;
        }

        let code = typeof body.code === "string" ? body.code.trim() : "";
        if (!code) {
          const listRes = await relayHttpRequest({
            relayUrl: target.relayUrl,
            adminToken: target.adminToken,
            proxy: target.proxy || "",
            method: "GET",
            apiPath: "api/sessions",
            timeoutMs: 10_000,
          });
          const list = Array.isArray(listRes.json?.sessions) ? listRes.json.sessions : [];
          if (list.length === 0) {
            sendJson(res, 200, { ok: true, disconnected: false, message: "当前没有在线会话" });
            return;
          }
          code = String(list[list.length - 1].code || "");
        }

        const delRes = await relayHttpRequest({
          relayUrl: target.relayUrl,
          adminToken: target.adminToken,
          proxy: target.proxy || "",
          method: "DELETE",
          apiPath: `api/sessions/${encodeURIComponent(code)}`,
          timeoutMs: 10_000,
        });
        if (delRes.status < 200 || delRes.status >= 300) {
          sendJson(res, 502, {
            ok: false,
            error: delRes.json?.error || `断开连接失败 (HTTP ${delRes.status})`,
          });
          return;
        }

        liveSessions = liveSessions.filter((s) => s.code !== code);
        await broadcastState();
        sendJson(res, 200, { ok: true, code, disconnected: true });
        return;
      }

      if (method === "POST" && pathname === "/api/profiles") {
        const body = await readJsonBody(req);
        const name = typeof body.name === "string" ? body.name.trim() : "";
        const mode = typeof body.mode === "string" ? body.mode.trim().toLowerCase() : "server";
        const cfg = loadConfig();
        const existing = cfg.profiles[name];

        const profileObj = { ...body, mode };
        if (mode === "server" && !profileObj.admin_token && existing?.mode === "server" && existing.admin_token) {
          profileObj.admin_token = existing.admin_token;
        }

        const updated = upsertProfile(name, profileObj, { activate: Boolean(body.activate) });
        syncBackendWs(true);
        await broadcastState();
        sendJson(res, 200, {
          ok: true,
          active_profile: updated.active_profile,
          profiles: sanitizeProfiles(updated.profiles),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/profiles/activate") {
        const body = await readJsonBody(req);
        const updated = setActiveProfile(body.name);
        syncBackendWs(true);
        await broadcastState();
        sendJson(res, 200, {
          ok: true,
          active_profile: updated.active_profile,
          target: sanitizeTarget(resolveActiveTarget()),
        });
        return;
      }

      if (method === "DELETE" && pathname.startsWith("/api/profiles/")) {
        const name = decodeURIComponent(pathname.slice("/api/profiles/".length));
        const updated = removeProfile(name);
        syncBackendWs(true);
        await broadcastState();
        sendJson(res, 200, {
          ok: true,
          active_profile: updated.active_profile,
          profiles: sanitizeProfiles(updated.profiles),
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: "Not found" });
    } catch (err) {
      sendJson(res, 400, {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(actualPort, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });

  syncBackendWs(false);
  const url = `http://127.0.0.1:${actualPort}`;
  if (openBrowser) {
    openUrlInBrowser(url);
  }

  const close = () =>
    new Promise((resolve) => {
      if (closed) {
        resolve();
        return;
      }
      closed = true;
      clearInterval(sseHeartbeat);
      disconnectBackendWs();
      for (const clientRes of Array.from(sseClients)) {
        try {
          clientRes.end();
        } catch {
          // ignore
        }
      }
      sseClients.clear();
      server.close(() => resolve());
      server.closeAllConnections?.();
    });

  return {
    url,
    port: actualPort,
    server,
    close,
  };
}
