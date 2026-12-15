/**
 * Local LAN relay process lifecycle manager & runtime environment detection.
 *
 * Manages on-demand spawning, health probing, reuse, and safe process-tree cleanup
 * of ../relay/relay_server.py for zero-config LAN / Virtual LAN (Tailscale/ZeroTier) mode.
 *
 * Pure Node.js ESM, zero dependencies.
 */

import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  clearRuntimeState,
  DEFAULT_INVITE_TTL_SEC,
  DEFAULT_LAN_PORT,
  getPaths,
  isPidAlive,
  loadRuntimeState,
  saveRuntimeState,
} from "./config-store.mjs";
import { detectLanCandidates, findAvailablePort } from "./network-utils.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RELAY_SCRIPT_PATH = path.resolve(__dirname, "..", "relay", "relay_server.py");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function detectNode() {
  return {
    ok: true,
    path: process.execPath,
    version: process.version,
  };
}

export function detectPython() {
  const candidates = [];
  const customPy = (process.env.REMOTE_ASSIST_PYTHON || "").trim();
  if (customPy) {
    candidates.push({ command: customPy, argsPrefix: [] });
  }
  candidates.push({ command: "python3", argsPrefix: [] });
  candidates.push({ command: "python", argsPrefix: [] });
  if (process.platform === "win32") {
    candidates.push({ command: "py", argsPrefix: ["-3"] });
  }

  let foundTooOld = null;

  for (const cand of candidates) {
    try {
      const res = spawnSync(
        cand.command,
        [
          ...cand.argsPrefix,
          "-c",
          "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')",
        ],
        {
          encoding: "utf8",
          timeout: 5000,
          windowsHide: true,
        }
      );
      if (res.error || res.status !== 0) continue;
      const versionStr = String(res.stdout || "").trim().split(/\r?\n/)[0]?.trim() || "";
      const match = /^(\d+)\.(\d+)\.(\d+)/.exec(versionStr);
      if (!match) continue;
      const major = Number(match[1]);
      const minor = Number(match[2]);
      if (major > 3 || (major === 3 && minor >= 10)) {
        return {
          ok: true,
          command: cand.command,
          argsPrefix: cand.argsPrefix,
          version: versionStr,
          hint: "",
        };
      }
      if (!foundTooOld) {
        foundTooOld = `${cand.command} (${versionStr})`;
      }
    } catch {
      // try next candidate
    }
  }

  let installHint;
  if (process.platform === "win32") {
    installHint = "winget install -e --id Python.Python.3.12";
  } else if (process.platform === "darwin") {
    installHint = "brew install python@3.12";
  } else {
    installHint = "sudo apt install -y python3  # 或使用对应发行版包管理器安装 Python 3.10+";
  }

  const prefix = foundTooOld
    ? `检测到 ${foundTooOld}，但本地中转需要 Python 3.10+。`
    : "未检测到可用的 Python 3.10+ 运行时。";

  return {
    ok: false,
    command: null,
    argsPrefix: [],
    version: null,
    hint: `${prefix}请安装后重试：${installHint}`,
  };
}

function probeHealth(localUrl, timeoutMs = 1500) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    let parsed;
    try {
      parsed = new URL("/health", localUrl);
    } catch {
      finish({ ok: false, activeSessions: 0 });
      return;
    }

    const req = http.request(
      {
        method: "GET",
        hostname: parsed.hostname.replace(/^\[|\]$/g, ""),
        port: parsed.port ? Number(parsed.port) : 80,
        path: "/health",
        timeout: timeoutMs,
        headers: { Accept: "application/json" },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          if (res.statusCode !== 200) {
            finish({ ok: false, activeSessions: 0 });
            return;
          }
          try {
            const json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            if (json && json.ok === true) {
              finish({
                ok: true,
                activeSessions: Number(json.active_sessions || 0),
              });
              return;
            }
          } catch {
            // ignore
          }
          finish({ ok: false, activeSessions: 0 });
        });
        res.on("error", () => finish({ ok: false, activeSessions: 0 }));
      }
    );

    req.on("timeout", () => {
      req.destroy();
      finish({ ok: false, activeSessions: 0 });
    });
    req.on("error", () => finish({ ok: false, activeSessions: 0 }));
    req.end();
  });
}

async function killPidTree(pid) {
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }

  if (process.platform === "win32") {
    try {
      spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
        encoding: "utf8",
        timeout: 8000,
        windowsHide: true,
      });
    } catch {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        // ignore
      }
    }
  } else {
    try {
      process.kill(-pid, "SIGTERM");
    } catch {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        // ignore
      }
    }

    const graceDeadline = Date.now() + 2000;
    while (Date.now() < graceDeadline && isPidAlive(pid)) {
      await sleep(80);
    }

    if (isPidAlive(pid)) {
      try {
        process.kill(-pid, "SIGKILL");
      } catch {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          // ignore
        }
      }
    }
  }

  // Wait briefly until OS fully reaps process & releases file handles (important on Windows)
  const reapDeadline = Date.now() + 3000;
  while (Date.now() < reapDeadline && isPidAlive(pid)) {
    await sleep(80);
  }
  await sleep(60);
  return true;
}

function readTail(filePath, maxBytes = 2048) {
  try {
    if (!fs.existsSync(filePath)) return "";
    const stat = fs.statSync(filePath);
    const start = Math.max(0, stat.size - maxBytes);
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.allocUnsafe(stat.size - start);
      const read = fs.readSync(fd, buf, 0, buf.length, start);
      return buf.subarray(0, read).toString("utf8").trim();
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return "";
  }
}

export async function getLocalLanStatus() {
  const runtime = loadRuntimeState();
  if (!runtime || !runtime.pid) {
    return {
      running: false,
      pid: null,
      host: null,
      port: null,
      localUrl: null,
      publicUrl: null,
      healthy: false,
      activeSessions: 0,
    };
  }

  const alive = isPidAlive(runtime.pid);
  if (!alive) {
    clearRuntimeState();
    return {
      running: false,
      pid: null,
      host: null,
      port: null,
      localUrl: null,
      publicUrl: null,
      healthy: false,
      activeSessions: 0,
    };
  }

  const localUrl = runtime.localUrl || `http://127.0.0.1:${runtime.port}`;
  const health = await probeHealth(localUrl, 1500);

  if (!health.ok && !isPidAlive(runtime.pid)) {
    clearRuntimeState();
    return {
      running: false,
      pid: null,
      host: null,
      port: null,
      localUrl: null,
      publicUrl: null,
      healthy: false,
      activeSessions: 0,
    };
  }

  return {
    running: true,
    pid: runtime.pid,
    host: runtime.host || null,
    port: runtime.port || null,
    localUrl,
    publicUrl: runtime.publicUrl || null,
    healthy: health.ok,
    activeSessions: health.activeSessions,
  };
}

export async function stopLocalLan() {
  const runtime = loadRuntimeState();
  if (!runtime || !runtime.pid) {
    clearRuntimeState();
    return {
      ok: true,
      stopped: false,
      pid: null,
    };
  }

  const pid = runtime.pid;
  const wasAlive = isPidAlive(pid);
  if (wasAlive) {
    await killPidTree(pid);
  }
  clearRuntimeState();

  return {
    ok: true,
    stopped: wasAlive,
    pid,
  };
}

export async function startLocalLan({
  host = "auto",
  port = DEFAULT_LAN_PORT,
  inviteTtlSec = DEFAULT_INVITE_TTL_SEC,
} = {}) {
  const candidatesInfo = await detectLanCandidates();
  const requestedHost = typeof host === "string" ? host.trim() : "auto";
  const chosenIp =
    !requestedHost || requestedHost.toLowerCase() === "auto"
      ? candidatesInfo.recommended || "127.0.0.1"
      : requestedHost;

  const desiredPort =
    Number.isInteger(Number(port)) && Number(port) >= 1 && Number(port) <= 65535
      ? Number(port)
      : DEFAULT_LAN_PORT;

  const ttl =
    Number.isFinite(Number(inviteTtlSec)) && Number(inviteTtlSec) >= 1 && Number(inviteTtlSec) <= 86400
      ? Math.floor(Number(inviteTtlSec))
      : DEFAULT_INVITE_TTL_SEC;

  // Check if an existing healthy local LAN relay matches host & port
  const existing = loadRuntimeState();
  if (existing && isPidAlive(existing.pid)) {
    const existingLocalUrl = existing.localUrl || `http://127.0.0.1:${existing.port}`;
    const health = await probeHealth(existingLocalUrl, 1500);
    const sameHost = existing.host === chosenIp;
    const samePort = existing.port === desiredPort || existing.requestedPort === desiredPort;

    if (health.ok && sameHost && samePort && existing.adminToken) {
      return {
        ok: true,
        alreadyRunning: true,
        pid: existing.pid,
        host: existing.host,
        port: existing.port,
        localUrl: existingLocalUrl,
        publicUrl: existing.publicUrl,
        adminToken: existing.adminToken,
        candidates: candidatesInfo.candidates,
      };
    }

    // Host/port changed or process is unhealthy: restart cleanly
    await stopLocalLan();
  } else if (existing) {
    clearRuntimeState();
  }

  const py = detectPython();
  if (!py.ok) {
    return {
      ok: false,
      alreadyRunning: false,
      pid: null,
      host: chosenIp,
      port: desiredPort,
      localUrl: null,
      publicUrl: null,
      adminToken: null,
      candidates: candidatesInfo.candidates,
      error: py.hint,
    };
  }

  if (!fs.existsSync(RELAY_SCRIPT_PATH)) {
    return {
      ok: false,
      alreadyRunning: false,
      pid: null,
      host: chosenIp,
      port: desiredPort,
      localUrl: null,
      publicUrl: null,
      adminToken: null,
      candidates: candidatesInfo.candidates,
      error: `未找到中转服务端脚本：${RELAY_SCRIPT_PATH}`,
    };
  }

  const actualPort = await findAvailablePort("0.0.0.0", desiredPort);
  const adminToken = crypto.randomBytes(32).toString("hex");
  const formattedHost =
    chosenIp.includes(":") && !chosenIp.startsWith("[") ? `[${chosenIp}]` : chosenIp;
  const localUrl = `http://127.0.0.1:${actualPort}`;
  const publicUrl = `http://${formattedHost}:${actualPort}`;

  const { logsDir } = getPaths();
  fs.mkdirSync(logsDir, { recursive: true, mode: 0o700 });
  const relayLogPath = path.join(logsDir, "relay-lan.log");
  const logFd = fs.openSync(relayLogPath, "a");

  let child;
  let exitedEarly = false;
  let earlyExitCode = null;

  try {
    child = spawn(py.command, [...py.argsPrefix, RELAY_SCRIPT_PATH], {
      detached: true,
      windowsHide: true,
      stdio: ["ignore", logFd, logFd],
      env: {
        ...process.env,
        PYTHONUTF8: "1",
        PYTHONUNBUFFERED: "1",
        RELAY_HOST: "0.0.0.0",
        RELAY_PORT: String(actualPort),
        RELAY_ADMIN_TOKEN: adminToken,
        RELAY_PUBLIC_URL: publicUrl,
        RELAY_TRUST_PROXY: "auto",
        RELAY_INVITE_TTL_SEC: String(ttl),
      },
    });
  } finally {
    try {
      fs.closeSync(logFd);
    } catch {
      // ignore
    }
  }

  child.once("exit", (code) => {
    exitedEarly = true;
    earlyExitCode = code;
  });
  child.once("error", () => {
    exitedEarly = true;
  });

  if (!child.pid) {
    return {
      ok: false,
      alreadyRunning: false,
      pid: null,
      host: chosenIp,
      port: actualPort,
      localUrl: null,
      publicUrl: null,
      adminToken: null,
      candidates: candidatesInfo.candidates,
      error: "启动本地局域网中转进程失败（未能获取子进程 PID）。",
    };
  }

  child.unref();

  const deadline = Date.now() + 10_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (exitedEarly) break;
    const h = await probeHealth(localUrl, 800);
    if (h.ok) {
      healthy = true;
      break;
    }
    await sleep(120);
  }

  if (!healthy) {
    await killPidTree(child.pid);
    const logTail = readTail(relayLogPath, 1000);
    const reason = exitedEarly
      ? `本地中转进程提前退出 (code=${earlyExitCode})`
      : `本地中转在 10 秒内未能通过 /health 健康检查 (${localUrl})`;
    return {
      ok: false,
      alreadyRunning: false,
      pid: null,
      host: chosenIp,
      port: actualPort,
      localUrl: null,
      publicUrl: null,
      adminToken: null,
      candidates: candidatesInfo.candidates,
      error: logTail ? `${reason}：\n${logTail}` : reason,
    };
  }

  saveRuntimeState({
    mode: "lan",
    pid: child.pid,
    host: chosenIp,
    port: actualPort,
    requestedPort: desiredPort,
    localUrl,
    publicUrl,
    adminToken,
    inviteTtlSec: ttl,
    startedAt: new Date().toISOString(),
  });

  return {
    ok: true,
    alreadyRunning: false,
    pid: child.pid,
    host: chosenIp,
    port: actualPort,
    localUrl,
    publicUrl,
    adminToken,
    candidates: candidatesInfo.candidates,
  };
}
