#!/usr/bin/env node
/**
 * Remote MCP Assist v3.0 — Cross-Platform CLI (Antigravity Exclusive)
 *
 * Zero npm dependencies (Node.js 20+ ESM stdlib only).
 * Supports:
 *   setup | ui | start | invite | status | doctor | disconnect | stop | profile | install-plugin
 */

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

import {
  getAssistHome,
  getPaths,
  loadConfig,
  upsertProfile,
  removeProfile,
  setActiveProfile,
  loadRuntimeState,
  resolveActiveTarget,
} from "../local-mcp/config-store.mjs";
import { detectLanCandidates, isPrivateHost } from "../local-mcp/network-utils.mjs";
import { connectAdminWs, waitForAgentConnection } from "../local-mcp/ws-client.mjs";
import {
  detectPython,
  detectNode,
  startLocalLan,
  stopLocalLan,
  getLocalLanStatus,
} from "../local-mcp/runtime-manager.mjs";
import { startWebConsole } from "../local-mcp/web-console.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const PLUGIN_TEMPLATE_DIR = path.join(REPO_ROOT, "antigravity-plugin");
const MCP_ENTRY_PATH = path.join(REPO_ROOT, "local-mcp", "index.mjs");
const DEFAULT_PLUGIN_NAME = "remote-mcp-assist";

function readPackageVersion() {
  try {
    const pkgPath = path.join(REPO_ROOT, "package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    if (pkg && typeof pkg.version === "string" && pkg.version.trim()) {
      return pkg.version.trim();
    }
  } catch {
    // fallback
  }
  return "3.0.0";
}

const APP_VERSION = readPackageVersion();

function parseNodeMajor(versionStr) {
  const m = String(versionStr || "").match(/^v?(\d+)/);
  return m ? Number(m[1]) : 0;
}

function maskToken(token) {
  if (!token || typeof token !== "string") return "(未设置)";
  if (token.length <= 8) return "****";
  return `${token.slice(0, 4)}...${token.slice(-4)} (${token.length}字符)`;
}

function parseIntInRange(raw, name, min, max, fallback) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new Error(`参数 ${name} 必须是 ${min}-${max} 之间的整数，当前值: ${raw}`);
  }
  return num;
}

function normalizeRelayUrl(rawUrl) {
  const cleaned = String(rawUrl || "").trim().replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`无效的服务器地址: ${rawUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`服务器地址必须以 http:// 或 https:// 开头: ${rawUrl}`);
  }
  return cleaned;
}

function isPrivateUrl(rawUrl) {
  if (!rawUrl) return false;
  try {
    return Boolean(isPrivateHost(new URL(rawUrl).hostname));
  } catch {
    return false;
  }
}

function validateProxyUrl(rawProxy) {
  if (!rawProxy) return "";
  const cleaned = String(rawProxy).trim();
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`无效的代理地址: ${rawProxy}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`代理地址必须以 http:// 或 https:// 开头: ${rawProxy}`);
  }
  return cleaned;
}

function formatCategoryLabel(category) {
  if (category === "lan") return "局域网";
  if (category === "vpn") return "虚拟局域网/VPN";
  return "虚拟网卡";
}

function getDefaultAntigravityPaths() {
  const geminiConfigDir = path.join(os.homedir(), ".gemini", "config");
  return {
    geminiConfigDir,
    defaultPluginDir: path.join(geminiConfigDir, "plugins", DEFAULT_PLUGIN_NAME),
    globalMcpConfigPath: path.join(geminiConfigDir, "mcp_config.json"),
    globalLegacySkillDir: path.join(geminiConfigDir, "skills", "remote-assist"),
  };
}

function readJsonFileSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return { exists: false, data: null, error: null };
    const text = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    return { exists: true, data: JSON.parse(text), error: null };
  } catch (err) {
    return { exists: true, data: null, error: err?.message || String(err) };
  }
}

/**
 * Strictly READ-ONLY inspection of Antigravity plugin install state & legacy global conflicts.
 * NEVER modifies anything in ~/.gemini/config/.
 */
function inspectAntigravityState(customDir) {
  const { defaultPluginDir, globalMcpConfigPath, globalLegacySkillDir } =
    getDefaultAntigravityPaths();
  const targetDir = customDir ? path.resolve(customDir) : defaultPluginDir;

  const pluginJsonPath = path.join(targetDir, "plugin.json");
  const mcpConfigPath = path.join(targetDir, "mcp_config.json");
  const logoPath = path.join(targetDir, "assets", "logo.svg");
  const skillPath = path.join(targetDir, "skills", "remote-assist", "SKILL.md");

  const pluginJson = readJsonFileSafe(pluginJsonPath);
  const mcpConfig = readJsonFileSafe(mcpConfigPath);
  const hasLogo = fs.existsSync(logoPath);
  const hasSkill = fs.existsSync(skillPath);

  const serverCfg = mcpConfig.data?.mcpServers?.[DEFAULT_PLUGIN_NAME] || null;
  const entryArg = Array.isArray(serverCfg?.args) ? serverCfg.args[0] : null;
  const entryExists = typeof entryArg === "string" && fs.existsSync(entryArg);

  const installed = Boolean(
    pluginJson.exists &&
      pluginJson.data &&
      mcpConfig.exists &&
      serverCfg &&
      hasLogo &&
      hasSkill
  );

  // Read-only legacy conflict detection
  const conflicts = [];
  const globalMcp = readJsonFileSafe(globalMcpConfigPath);
  if (globalMcp.exists && globalMcp.data && typeof globalMcp.data.mcpServers === "object") {
    const servers = globalMcp.data.mcpServers || {};
    if (Object.prototype.hasOwnProperty.call(servers, "remote-helper")) {
      conflicts.push({
        type: "global_mcp_server",
        name: "remote-helper",
        path: globalMcpConfigPath,
        message:
          "检测到全局 mcp_config.json 中存在旧版 MCP 服务 remote-helper；建议在启用新版插件后按需手动清理旧项（本工具不会修改你的全局配置）。",
      });
    }
    if (Object.prototype.hasOwnProperty.call(servers, DEFAULT_PLUGIN_NAME)) {
      conflicts.push({
        type: "global_mcp_server",
        name: DEFAULT_PLUGIN_NAME,
        path: globalMcpConfigPath,
        message: `检测到全局 mcp_config.json 中已存在同名 MCP 服务 ${DEFAULT_PLUGIN_NAME}，可能与插件内 MCP 服务冲突；建议手动移除全局重复项（本工具不会修改你的全局配置）。`,
      });
    }
  }

  if (fs.existsSync(globalLegacySkillDir)) {
    conflicts.push({
      type: "global_skill",
      name: "remote-assist",
      path: globalLegacySkillDir,
      message:
        "检测到全局 skills/remote-assist 目录已存在旧版独立技能，可能与插件内置技能同名；建议按需手动移除或备份旧目录（本工具不会修改你的全局配置）。",
    });
  }

  return {
    target_dir: targetDir,
    is_default_dir: path.resolve(targetDir) === path.resolve(defaultPluginDir),
    installed,
    plugin_name: pluginJson.data?.name || null,
    plugin_version: pluginJson.data?.version || null,
    files: {
      plugin_json: pluginJson.exists && !pluginJson.error,
      mcp_config: mcpConfig.exists && !mcpConfig.error && Boolean(serverCfg),
      logo: hasLogo,
      skill: hasSkill,
    },
    mcp_entry_path: entryArg,
    mcp_entry_exists: entryExists,
    conflicts,
  };
}

/**
 * Zero-dependency HTTP/HTTPS JSON client with optional HTTP proxy support.
 */
async function openProxyConnectTunnel(proxyUrlObj, targetHost, targetPort, timeoutMs) {
  const proxyHost = proxyUrlObj.hostname;
  const proxyPort = Number(proxyUrlObj.port) || (proxyUrlObj.protocol === "https:" ? 443 : 80);

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, sock) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(sock);
    };

    const socket = net.connect({ host: proxyHost, port: proxyPort });
    const timer = setTimeout(() => {
      socket.destroy();
      finish(new Error(`连接代理超时 (${proxyHost}:${proxyPort})`));
    }, timeoutMs);

    socket.on("error", (err) => {
      finish(new Error(`代理连接失败: ${err.message}`));
    });

    socket.on("connect", () => {
      const headers = [
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1`,
        `Host: ${targetHost}:${targetPort}`,
        "Proxy-Connection: Keep-Alive",
      ];
      if (proxyUrlObj.username || proxyUrlObj.password) {
        const auth = Buffer.from(
          `${decodeURIComponent(proxyUrlObj.username)}:${decodeURIComponent(proxyUrlObj.password)}`
        ).toString("base64");
        headers.push(`Proxy-Authorization: Basic ${auth}`);
      }
      socket.write(`${headers.join("\r\n")}\r\n\r\n`);
    });

    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) {
        if (buf.length > 16384) {
          socket.destroy();
          finish(new Error("代理响应头过长"));
        }
        return;
      }
      socket.off("data", onData);
      const headerText = buf.subarray(0, idx).toString("latin1");
      const statusLine = headerText.split("\r\n")[0] || "";
      const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d+)/i);
      const code = match ? Number(match[1]) : 0;
      if (code !== 200) {
        socket.destroy();
        finish(new Error(`代理 CONNECT 隧道建立失败: ${statusLine || "未知响应"}`));
        return;
      }
      const leftover = buf.subarray(idx + 4);
      if (leftover.length > 0) {
        socket.unshift(leftover);
      }
      finish(null, socket);
    };
    socket.on("data", onData);
  });
}

async function relayRequest(baseUrl, adminToken, method, reqPath, options = {}) {
  const { body = null, proxy = "", timeoutMs = 15000 } = options;
  const targetUrl = new URL(reqPath, `${String(baseUrl).replace(/\/+$/, "")}/`);
  const isHttps = targetUrl.protocol === "https:";
  const payload = body !== null && body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;

  const headers = {
    Accept: "application/json",
    "User-Agent": `remote-mcp-assist-cli/${APP_VERSION}`,
  };
  if (adminToken) {
    headers.Authorization = `Bearer ${adminToken}`;
  }
  if (payload) {
    headers["Content-Type"] = "application/json; charset=utf-8";
    headers["Content-Length"] = String(payload.length);
  }

  let reqOptions;
  let transport = isHttps ? https : http;
  let tunnelSocket = null;

  if (proxy && String(proxy).trim() && !isPrivateHost(targetUrl.hostname)) {
    const proxyUrlObj = new URL(String(proxy).trim());
    if (isHttps) {
      const targetPort = Number(targetUrl.port) || 443;
      const rawSock = await openProxyConnectTunnel(
        proxyUrlObj,
        targetUrl.hostname,
        targetPort,
        timeoutMs
      );
      tunnelSocket = tls.connect({
        socket: rawSock,
        servername: net.isIP(targetUrl.hostname) ? undefined : targetUrl.hostname,
      });
      reqOptions = {
        method,
        hostname: targetUrl.hostname,
        port: targetPort,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers,
        createConnection: () => tunnelSocket,
      };
    } else {
      transport = proxyUrlObj.protocol === "https:" ? https : http;
      const proxyPort =
        Number(proxyUrlObj.port) || (proxyUrlObj.protocol === "https:" ? 443 : 80);
      const proxyHeaders = { ...headers, Host: targetUrl.host };
      if (proxyUrlObj.username || proxyUrlObj.password) {
        const auth = Buffer.from(
          `${decodeURIComponent(proxyUrlObj.username)}:${decodeURIComponent(proxyUrlObj.password)}`
        ).toString("base64");
        proxyHeaders["Proxy-Authorization"] = `Basic ${auth}`;
      }
      reqOptions = {
        method,
        hostname: proxyUrlObj.hostname,
        port: proxyPort,
        path: targetUrl.toString(),
        headers: proxyHeaders,
      };
    }
  } else {
    reqOptions = {
      method,
      hostname: targetUrl.hostname,
      port: Number(targetUrl.port) || (isHttps ? 443 : 80),
      path: `${targetUrl.pathname}${targetUrl.search}`,
      headers,
    };
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err, res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(res);
    };

    const req = transport.request(reqOptions, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        let data = null;
        try {
          data = raw ? JSON.parse(raw) : null;
        } catch {
          data = null;
        }
        const status = res.statusCode || 0;
        done(null, {
          status,
          ok: status >= 200 && status < 300,
          data,
          raw,
        });
      });
    });

    const timer = setTimeout(() => {
      req.destroy(new Error(`请求超时 (${timeoutMs}ms): ${method} ${reqPath}`));
    }, timeoutMs);

    req.on("error", (err) => {
      if (tunnelSocket && !tunnelSocket.destroyed) {
        tunnelSocket.destroy();
      }
      done(new Error(`请求失败 (${targetUrl.origin}${reqPath}): ${err.message}`));
    });

    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function parseArgs(argv) {
  const valueFlags = new Set([
    "port",
    "host",
    "ttl",
    "mode",
    "profile",
    "url",
    "token",
    "proxy",
    "code",
    "dir",
    "plugin-dir",
    "timeout",
  ]);
  const boolFlags = new Set([
    "json",
    "no-open",
    "detach",
    "activate",
    "dry-run",
    "wait",
    "help",
    "version",
  ]);

  const positionals = [];
  const opts = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h") {
      opts.help = true;
      continue;
    }
    if (arg === "-v") {
      opts.version = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      positionals.push(arg);
      continue;
    }

    const eqIdx = arg.indexOf("=");
    let flagName;
    let inlineVal = null;
    if (eqIdx !== -1) {
      flagName = arg.slice(2, eqIdx);
      inlineVal = arg.slice(eqIdx + 1);
    } else {
      flagName = arg.slice(2);
    }

    if (boolFlags.has(flagName)) {
      if (inlineVal !== null) {
        opts[flagName] = !["0", "false", "no"].includes(inlineVal.toLowerCase());
      } else {
        opts[flagName] = true;
      }
      continue;
    }

    if (valueFlags.has(flagName)) {
      if (inlineVal !== null) {
        opts[flagName] = inlineVal;
      } else {
        if (i + 1 >= argv.length) {
          throw new Error(`参数 --${flagName} 缺少取值`);
        }
        opts[flagName] = argv[i + 1];
        i += 1;
      }
      continue;
    }

    throw new Error(`未知参数: --${flagName}（运行 remote-assist --help 查看用法）`);
  }

  return { positionals, opts };
}

function printHelp() {
  console.log(`Remote MCP Assist v${APP_VERSION} — Antigravity 专属远程协助 CLI

用法:
  node bin/remote-assist.mjs <命令> [选项]

核心命令:
  setup                          交互式安装向导（配置局域网或自备服务器，并安装 Antigravity 插件）
  ui [--port 19440] [--no-open]  启动 127.0.0.1 跨平台本地 Web 控制台（实时状态灯与桌面通知）
  start [选项]                   启动本地局域网中转、生成首条协助链接并实时显示上线状态
    --host <auto|IP>               指定对外播报的局域网 / Tailscale IP（默认 auto）
    --port <19443>                 本地监听端口（默认 19443）
    --ttl <900>                    链接有效期秒数（默认 900）
    --detach                       启动并打印链接后立即返回（中转留在后台运行）
    --json                         以 JSON 格式输出（自动与 --detach 配合使用更佳）
  invite [选项]                  按当前或指定模式签发一条一次性协助链接
    --mode <auto|lan|server>       指定连接模式（默认 auto）
    --profile <NAME>               指定自备服务器 Profile 名称
    --host <auto|IP>               LAN 模式可选指定 IP
    --port <19443>                 LAN 模式可选指定端口
    --ttl <900>                    链接有效期秒数（默认 900）
    --wait [--timeout 120]         生成链接后实时等待对方连上
    --json                         以 JSON 格式输出
  status [--profile NAME] [--json]
                                 查看当前模式、本地中转状态与在线远程会话
  doctor [--dir PATH] [--json]   检测 Node/Python、局域网/VPN 网卡、配置、插件与冲突状态
  disconnect [--code CODE] [--profile NAME] [--json]
                                 主动断开当前在线的远程会话
  stop [--json]                  断开在线会话并停止本机启动的局域网中转进程

服务器 Profile 管理:
  profile list [--json]          列出所有配置（内置 lan + 自备服务器）
  profile add <name> --url <URL> --token <TOKEN> [--proxy <URL>] [--activate]
                                 添加或更新自备服务器（支持 https://域名 与 http://IP:端口）
  profile use <name>             切换默认激活的 Profile（如 lan 或 my-vps）
  profile remove <name>          删除指定服务器 Profile（不可删除内置 lan）

Antigravity 插件安装:
  install-plugin [--dir PATH] [--dry-run] [--json]
                                 安装/更新 Antigravity 专属插件（默认 ~/.gemini/config/plugins/remote-mcp-assist）

示例:
  node bin/remote-assist.mjs setup
  node bin/remote-assist.mjs ui
  node bin/remote-assist.mjs start --host auto --port 19443
  node bin/remote-assist.mjs profile add my-vps --url http://203.0.113.10:19443 --token <TOKEN> --activate
  node bin/remote-assist.mjs invite --mode server --profile my-vps
  node bin/remote-assist.mjs doctor --json
`);
}

function printInviteDetails(invite, meta = {}) {
  const { mode, profile, publicUrl } = meta;
  const modeText = mode === "lan" ? "局域网 / 虚拟局域网直连 (lan)" : `自备服务器 (${profile || "server"})`;
  console.log("");
  console.log(`=== 远程协助链接已生成 [${modeText}] ===`);
  if (publicUrl) {
    console.log(`服务地址: ${publicUrl}`);
  }
  if (invite.expires_at) {
    console.log(`过期时间: ${invite.expires_at}（未使用 ${invite.ttl_sec || 900} 秒后失效，连上后不限时）`);
  }
  console.log("");
  if (invite.share_text) {
    console.log("--- 可直接复制发给对方 ---");
    console.log(invite.share_text);
    console.log("--------------------------");
  }
  console.log("");
  console.log(`网页短链:        ${invite.web_url}`);
  if (invite.ps_cmd) {
    console.log(`Windows 命令:    ${invite.ps_cmd}`);
  }
  if (invite.sh_cmd) {
    console.log(`macOS/Linux命令: ${invite.sh_cmd}`);
  }
  if (mode === "lan") {
    console.log("");
    console.log("局域网提示: 对方需与本机处于同一局域网，或同属 Tailscale / ZeroTier 虚拟局域网。");
    if (process.platform === "win32") {
      console.log(
        "Windows 防火墙提示: 若对方首次打不开链接，请右键以「管理员身份运行」PowerShell 执行: .\\scripts\\lan-firewall.ps1 -Action Allow"
      );
    }
  }
}

async function resolveConnectionInfo(target) {
  const runtime = loadRuntimeState();
  if (target.mode === "lan") {
    const lanStatus = await getLocalLanStatus();
    if (!lanStatus.running || !lanStatus.healthy) {
      return {
        ready: false,
        mode: "lan",
        profile: target.profileName || "lan",
        apiUrl: "",
        publicUrl: "",
        adminToken: "",
        proxy: "",
        lanStatus,
      };
    }
    return {
      ready: true,
      mode: "lan",
      profile: target.profileName || "lan",
      apiUrl: lanStatus.localUrl || target.relayUrl || `http://127.0.0.1:${lanStatus.port}`,
      publicUrl: lanStatus.publicUrl || target.publicUrl || "",
      adminToken: target.adminToken || runtime?.adminToken || runtime?.admin_token || "",
      proxy: "",
      lanStatus,
    };
  }

  return {
    ready: Boolean(target.relayUrl && target.adminToken),
    mode: "server",
    profile: target.profileName || "server",
    apiUrl: target.relayUrl || "",
    publicUrl: target.publicUrl || target.relayUrl || "",
    adminToken: target.adminToken || "",
    proxy: target.proxy || "",
    lanStatus: null,
  };
}

function buildInstallPluginPlan(customDir) {
  const { defaultPluginDir } = getDefaultAntigravityPaths();
  const targetDir = customDir ? path.resolve(customDir) : defaultPluginDir;

  const srcPluginJson = path.join(PLUGIN_TEMPLATE_DIR, "plugin.json");
  const srcLogo = path.join(PLUGIN_TEMPLATE_DIR, "assets", "logo.svg");
  const srcSkill = path.join(PLUGIN_TEMPLATE_DIR, "skills", "remote-assist", "SKILL.md");

  for (const requiredPath of [srcPluginJson, srcLogo, srcSkill, MCP_ENTRY_PATH]) {
    if (!fs.existsSync(requiredPath)) {
      throw new Error(`缺少必需的源码文件: ${requiredPath}`);
    }
  }

  const mcpConfig = {
    mcpServers: {
      [DEFAULT_PLUGIN_NAME]: {
        command: process.execPath,
        args: [MCP_ENTRY_PATH],
      },
    },
  };

  const files = [
    { src: srcPluginJson, dest: path.join(targetDir, "plugin.json"), type: "copy" },
    { src: srcLogo, dest: path.join(targetDir, "assets", "logo.svg"), type: "copy" },
    {
      src: srcSkill,
      dest: path.join(targetDir, "skills", "remote-assist", "SKILL.md"),
      type: "copy",
    },
    {
      dest: path.join(targetDir, "mcp_config.json"),
      type: "generate",
      content: `${JSON.stringify(mcpConfig, null, 2)}\n`,
    },
  ];

  const preCheck = inspectAntigravityState(targetDir);
  return {
    targetDir,
    isDefaultDir: preCheck.is_default_dir,
    mcpConfig,
    files,
    conflicts: preCheck.conflicts,
  };
}

async function cmdInstallPlugin(opts) {
  const dryRun = Boolean(opts["dry-run"]);
  const asJson = Boolean(opts.json);
  const plan = buildInstallPluginPlan(opts.dir);

  if (!dryRun) {
    fs.mkdirSync(plan.targetDir, { recursive: true });
    fs.mkdirSync(path.join(plan.targetDir, "assets"), { recursive: true });
    fs.mkdirSync(path.join(plan.targetDir, "skills", "remote-assist"), { recursive: true });

    for (const item of plan.files) {
      if (item.type === "copy") {
        fs.copyFileSync(item.src, item.dest);
      } else {
        fs.writeFileSync(item.dest, item.content, "utf8");
      }
    }
  }

  const result = {
    ok: true,
    dry_run: dryRun,
    plugin_name: DEFAULT_PLUGIN_NAME,
    target_dir: plan.targetDir,
    files: plan.files.map((f) => f.dest),
    mcp_config: plan.mcpConfig,
    conflicts: plan.conflicts,
  };

  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
    return 0;
  }

  console.log(dryRun ? "=== 插件安装预演 (dry-run，未写入文件) ===" : "=== Antigravity 专属插件安装完成 ===");
  console.log(`目标目录: ${plan.targetDir}`);
  console.log("包含文件:");
  for (const dest of result.files) {
    console.log(`  - ${dest}`);
  }
  console.log("");
  console.log(`MCP 服务名: ${DEFAULT_PLUGIN_NAME}`);
  console.log(`Node 路径:  ${process.execPath}`);
  console.log(`MCP 入口:   ${MCP_ENTRY_PATH}`);

  if (plan.conflicts.length > 0) {
    console.log("");
    console.log("[注意] 检测到以下全局配置冲突提示（本工具未改动你的原有全局配置）：");
    for (const c of plan.conflicts) {
      console.log(`  - ${c.message}`);
      console.log(`    位置: ${c.path}`);
    }
  }

  if (!dryRun) {
    console.log("");
    console.log("下一步: 打开 Antigravity 即可自动识别该插件，直接对话「帮对方修电脑」开始使用。");
  }
  return 0;
}

async function cmdProfile(positionals, opts) {
  const sub = (positionals[0] || "list").toLowerCase();
  const asJson = Boolean(opts.json);

  if (sub === "list" || sub === "ls") {
    const cfg = loadConfig();
    const entries = Object.entries(cfg.profiles || {}).map(([name, prof]) => ({
      name,
      active: cfg.active_profile === name,
      mode: prof.mode,
      ...(prof.mode === "lan"
        ? {
            host: prof.host || "auto",
            port: prof.port || 19443,
            invite_ttl_sec: prof.invite_ttl_sec || 900,
          }
        : {
            relay_url: prof.relay_url,
            has_token: Boolean(prof.admin_token),
            token_preview: maskToken(prof.admin_token),
            proxy: prof.proxy || "",
          }),
    }));

    if (asJson) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            active_profile: cfg.active_profile,
            profiles: entries,
          },
          null,
          2
        )
      );
      return 0;
    }

    console.log(`当前激活 Profile: ${cfg.active_profile}`);
    console.log("");
    for (const p of entries) {
      const mark = p.active ? "*" : " ";
      if (p.mode === "lan") {
        console.log(`${mark} ${p.name}  [lan]  host=${p.host}  port=${p.port}  ttl=${p.invite_ttl_sec}s`);
      } else {
        const proxyStr = p.proxy ? `  proxy=${p.proxy}` : "";
        console.log(
          `${mark} ${p.name}  [server]  url=${p.relay_url}  token=${p.token_preview}${proxyStr}`
        );
      }
    }
    return 0;
  }

  if (sub === "add" || sub === "set") {
    const name = positionals[1];
    if (!name || !/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
      throw new Error("请提供合法的 Profile 名称（1-64位字母、数字、点、下划线或连字符），例如: profile add my-vps --url ... --token ...");
    }
    if (name === "lan") {
      throw new Error("名称 lan 为内置局域网模式保留，请使用其他名称（例如 my-vps）");
    }
    if (!opts.url) {
      throw new Error("缺少必需参数 --url（例如 https://assist.example.com 或 http://203.0.113.10:19443）");
    }
    if (!opts.token || String(opts.token).trim().length < 16) {
      throw new Error("缺少合法参数 --token（管理员密钥长度至少 16 位）");
    }

    const relayUrl = normalizeRelayUrl(opts.url);
    const adminToken = String(opts.token).trim();
    const proxy = validateProxyUrl(opts.proxy);
    const activate = Boolean(opts.activate);

    const profileObj = {
      mode: "server",
      relay_url: relayUrl,
      admin_token: adminToken,
      ...(proxy ? { proxy } : {}),
    };

    const updated = upsertProfile(name, profileObj, { activate });
    if (asJson) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            action: "add",
            name,
            active_profile: updated.active_profile,
            relay_url: relayUrl,
            token_preview: maskToken(adminToken),
            proxy: proxy || "",
          },
          null,
          2
        )
      );
      return 0;
    }

    console.log(`已保存服务器 Profile: ${name} (${relayUrl})`);
    console.log(`密钥预览: ${maskToken(adminToken)}`);
    if (proxy) console.log(`代理设置: ${proxy}`);
    console.log(`当前激活: ${updated.active_profile}`);
    return 0;
  }

  if (sub === "use" || sub === "activate") {
    const name = positionals[1];
    if (!name) {
      throw new Error("请指定要切换的 Profile 名称，例如: profile use lan");
    }
    const updated = setActiveProfile(name);
    if (asJson) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            action: "use",
            active_profile: updated?.active_profile || name,
          },
          null,
          2
        )
      );
      return 0;
    }
    console.log(`已切换当前激活 Profile 为: ${updated?.active_profile || name}`);
    return 0;
  }

  if (sub === "remove" || sub === "rm" || sub === "delete") {
    const name = positionals[1];
    if (!name) {
      throw new Error("请指定要删除的 Profile 名称，例如: profile remove my-vps");
    }
    const updated = removeProfile(name);
    if (asJson) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            action: "remove",
            removed: name,
            active_profile: updated?.active_profile || loadConfig().active_profile,
          },
          null,
          2
        )
      );
      return 0;
    }
    console.log(`已删除 Profile: ${name}`);
    console.log(`当前激活: ${updated?.active_profile || loadConfig().active_profile}`);
    return 0;
  }

  throw new Error(`未知的 profile 子命令: ${sub}（支持 list | add | use | remove）`);
}

async function cmdDoctor(opts) {
  const asJson = Boolean(opts.json);
  const nodeInfo = await Promise.resolve(detectNode());
  const nodeMajor = parseNodeMajor(nodeInfo?.version || process.version);
  const nodeOk = Boolean(nodeInfo?.ok !== false && nodeMajor >= 20);

  const pythonInfo = await Promise.resolve(detectPython());
  const paths = getPaths();
  const lanCandidates = await Promise.resolve(detectLanCandidates());
  const cfg = loadConfig();
  const target = resolveActiveTarget();
  const lanStatus = await getLocalLanStatus();
  const pluginState = inspectAntigravityState(opts.dir);

  let targetReachable = null;
  let targetInfo = null;
  let targetError = null;
  const conn = await resolveConnectionInfo(target);
  if (conn.ready && conn.apiUrl && conn.adminToken) {
    try {
      const resp = await relayRequest(conn.apiUrl, conn.adminToken, "GET", "/api/info", {
        proxy: conn.proxy,
        timeoutMs: 3500,
      });
      targetReachable = resp.ok;
      if (resp.ok) targetInfo = resp.data;
      else targetError = resp.data?.error || `HTTP ${resp.status}`;
    } catch (err) {
      targetReachable = false;
      targetError = err.message;
    }
  }

  const sanitizedProfiles = Object.entries(cfg.profiles || {}).map(([name, prof]) => ({
    name,
    mode: prof.mode,
    active: cfg.active_profile === name,
    ...(prof.mode === "lan"
      ? { host: prof.host || "auto", port: prof.port || 19443 }
      : {
          relay_url: prof.relay_url,
          has_token: Boolean(prof.admin_token),
          proxy: prof.proxy || "",
        }),
  }));

  const report = {
    ok: nodeOk,
    version: APP_VERSION,
    lan_ready: Boolean(nodeOk && pythonInfo?.ok),
    server_ready: nodeOk,
    platform: process.platform,
    assist_home: getAssistHome(),
    paths,
    node: {
      ok: nodeOk,
      version: nodeInfo?.version || process.version,
      major: nodeMajor,
      path: nodeInfo?.path || process.execPath,
    },
    python: {
      ok: Boolean(pythonInfo?.ok),
      command: pythonInfo?.command || null,
      version: pythonInfo?.version || null,
      hint: pythonInfo?.hint || null,
    },
    network: {
      recommended: lanCandidates?.recommended || null,
      candidates: lanCandidates?.candidates || [],
    },
    config: {
      active_profile: cfg.active_profile,
      active_mode: target.mode,
      source: target.source,
      profiles: sanitizedProfiles,
    },
    local_lan: lanStatus,
    active_target: {
      ready: conn.ready,
      mode: conn.mode,
      profile: conn.profile,
      public_url: conn.publicUrl || null,
      is_private_host: isPrivateUrl(conn.publicUrl || conn.apiUrl),
      reachable: targetReachable,
      info: targetInfo,
      error: targetError,
    },
    antigravity_plugin: pluginState,
    conflicts: pluginState.conflicts,
  };

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
    return nodeOk ? 0 : 1;
  }

  console.log(`=== Remote MCP Assist v${APP_VERSION} 环境体检 ===`);
  console.log(
    `${nodeOk ? "[OK]" : "[ERR]"} Node.js: ${report.node.version} (${report.node.path})`
  );
  if (report.python.ok) {
    console.log(
      `[OK] Python: ${report.python.version || "已就绪"} (${report.python.command})`
    );
  } else {
    console.log(
      `[WARN] Python >= 3.10 未就绪（局域网直连需要 Python；仅连自备服务器可忽略）`
    );
    if (report.python.hint) {
      console.log(`       安装提示: ${report.python.hint}`);
    }
  }

  console.log(`[INFO] 配置目录: ${report.assist_home}`);
  console.log(
    `[INFO] 当前模式: ${report.config.active_profile} (${report.config.active_mode}, 来源: ${report.config.source})`
  );

  const cands = report.network.candidates || [];
  if (cands.length > 0) {
    const recIp =
      typeof report.network.recommended === "string"
        ? report.network.recommended
        : report.network.recommended?.ip || cands[0].ip;
    console.log(`[OK] 可用本机 IP (${cands.length} 个，推荐: ${recIp}):`);
    for (const c of cands) {
      const desc = c.label || `${c.ip} [${formatCategoryLabel(c.category)}] ${c.iface || ""}`.trim();
      console.log(`     - ${desc}`);
    }
  } else {
    console.log("[WARN] 未检测到局域网或虚拟局域网 IPv4 地址");
  }

  if (lanStatus.running) {
    console.log(
      `[${lanStatus.healthy ? "OK" : "WARN"}] 本地局域网中转: 运行中 (PID=${lanStatus.pid}, ${lanStatus.publicUrl || lanStatus.localUrl}, 在线会话=${lanStatus.activeSessions ?? 0})`
    );
  } else {
    console.log("[INFO] 本地局域网中转: 未运行（按需启动，绝不开机自启）");
  }

  if (targetReachable === true) {
    console.log(
      `[OK] 当前目标连通性: 正常 (${report.active_target.public_url || conn.apiUrl})`
    );
  } else if (targetReachable === false) {
    console.log(`[WARN] 当前目标连通性: 失败 (${targetError})`);
  }

  if (pluginState.installed) {
    console.log(
      `[OK] Antigravity 插件: 已安装 (${pluginState.target_dir}, v${pluginState.plugin_version || "?"})`
    );
    if (!pluginState.mcp_entry_exists) {
      console.log(
        `[WARN] 插件 mcp_config.json 指向的入口文件不存在: ${pluginState.mcp_entry_path}`
      );
    }
  } else {
    console.log(
      `[INFO] Antigravity 插件: 尚未安装到 ${pluginState.target_dir}（可运行 node bin/remote-assist.mjs install-plugin）`
    );
  }

  if (pluginState.conflicts.length > 0) {
    console.log("");
    console.log("[WARN] 检测到可能冲突的原有全局配置（未自动改动）：");
    for (const c of pluginState.conflicts) {
      console.log(`  - ${c.message}`);
      console.log(`    位置: ${c.path}`);
    }
  }

  return nodeOk ? 0 : 1;
}

async function cmdStatus(opts) {
  const asJson = Boolean(opts.json);
  const cfg = loadConfig();
  const target = resolveActiveTarget(opts.profile ? { profile: opts.profile } : {});
  const lanStatus = await getLocalLanStatus();
  const conn = await resolveConnectionInfo(target);

  let sessions = [];
  let relayInfo = null;
  let relayError = null;

  if (conn.ready && conn.apiUrl && conn.adminToken) {
    try {
      const [sessResp, infoResp] = await Promise.all([
        relayRequest(conn.apiUrl, conn.adminToken, "GET", "/api/sessions", {
          proxy: conn.proxy,
          timeoutMs: 5000,
        }),
        relayRequest(conn.apiUrl, conn.adminToken, "GET", "/api/info", {
          proxy: conn.proxy,
          timeoutMs: 5000,
        }).catch(() => null),
      ]);
      if (sessResp.ok) {
        sessions = Array.isArray(sessResp.data?.sessions) ? sessResp.data.sessions : [];
      } else {
        relayError = sessResp.data?.error || `HTTP ${sessResp.status}`;
      }
      if (infoResp && infoResp.ok) {
        relayInfo = infoResp.data;
      }
    } catch (err) {
      relayError = err.message;
    }
  }

  const out = {
    ok: !relayError,
    active_profile: cfg.active_profile,
    target: {
      mode: conn.mode,
      profile: conn.profile,
      ready: conn.ready,
      public_url: conn.publicUrl || relayInfo?.public_url || null,
    },
    local_lan: lanStatus,
    relay_info: relayInfo,
    sessions,
    error: relayError,
  };

  if (asJson) {
    console.log(JSON.stringify(out, null, 2));
    return 0;
  }

  console.log(`=== Remote MCP Assist 状态 ===`);
  console.log(`激活 Profile: ${cfg.active_profile}（当前查询: ${conn.profile} / ${conn.mode}）`);
  if (out.target.public_url) {
    console.log(`服务地址:     ${out.target.public_url}`);
  }
  console.log(
    `本地 LAN 中转: ${
      lanStatus.running
        ? `运行中 (PID=${lanStatus.pid}, ${lanStatus.publicUrl || lanStatus.localUrl})`
        : "未运行"
    }`
  );

  if (relayError) {
    console.log(`中转查询失败: ${relayError}`);
  } else if (!conn.ready) {
    console.log(
      conn.mode === "lan"
        ? "当前在线会话: 0（本地 LAN 中转未启动，可运行 start / invite / ui 启动）"
        : "当前服务器配置不完整，请先运行 setup 或 profile add。"
    );
  } else if (sessions.length === 0) {
    const pending = relayInfo?.pending_invites ?? 0;
    console.log(`当前在线会话: 0（等待中的有效链接: ${pending}）`);
  } else {
    console.log(`当前在线会话: ${sessions.length}`);
    for (const s of sessions) {
      const stateLabel = s.status === "reconnecting" ? "🟠 重连中" : "🟢 在线";
      const adminLabel = s.is_admin === true ? "管理员" : s.is_admin === false ? "标准用户" : "未知权限";
      console.log(
        `  - [${stateLabel}] ${s.hostname || "未知主机"} (${s.os || "?"}/${s.arch || "?"}, 用户: ${s.user || "?"}, ${adminLabel}, code=${s.code})`
      );
    }
  }

  return 0;
}

async function ensureLanStarted(opts, target) {
  const py = await Promise.resolve(detectPython());
  if (!py?.ok) {
    throw new Error(
      `局域网模式需要本机安装 Python 3.10+。${py?.hint ? `\n安装命令: ${py.hint}` : ""}`
    );
  }
  const host = opts.host || target?.host || "auto";
  const port = parseIntInRange(opts.port, "--port", 1, 65535, target?.port || 19443);
  const ttl = parseIntInRange(opts.ttl, "--ttl", 1, 86400, target?.inviteTtlSec || 900);

  const started = await startLocalLan({ host, port, inviteTtlSec: ttl });
  if (!started || !started.ok) {
    throw new Error(started?.error || "启动本地局域网中转服务失败");
  }
  return { started, ttl };
}

async function cmdInvite(opts) {
  const asJson = Boolean(opts.json);
  const modeOpt = opts.mode ? String(opts.mode).toLowerCase() : "auto";
  if (!["auto", "lan", "server"].includes(modeOpt)) {
    throw new Error(`--mode 仅支持 auto | lan | server，当前值: ${opts.mode}`);
  }

  const override = {};
  if (opts.profile) override.profile = opts.profile;
  if (modeOpt !== "auto") override.mode = modeOpt;

  const target = resolveActiveTarget(override);
  const ttl = parseIntInRange(opts.ttl, "--ttl", 1, 86400, target.inviteTtlSec || 900);

  let apiUrl = "";
  let publicUrl = "";
  let adminToken = "";
  let proxy = "";
  let actualMode = target.mode;
  let profileName = target.profileName || actualMode;

  if (actualMode === "lan") {
    const lanStatus = await getLocalLanStatus();
    const runtime = loadRuntimeState();
    const needStart =
      !lanStatus.running ||
      !lanStatus.healthy ||
      Boolean(opts.host) ||
      Boolean(opts.port);

    if (needStart) {
      const { started } = await ensureLanStarted(opts, target);
      apiUrl = started.localUrl;
      publicUrl = started.publicUrl;
      adminToken = started.adminToken;
    } else {
      apiUrl = lanStatus.localUrl || `http://127.0.0.1:${lanStatus.port}`;
      publicUrl = lanStatus.publicUrl || "";
      adminToken = target.adminToken || runtime?.adminToken || runtime?.admin_token || "";
    }
  } else {
    if (!target.relayUrl || !target.adminToken) {
      throw new Error(
        `自备服务器配置不完整（Profile: ${profileName}）。请先运行: node bin/remote-assist.mjs profile add my-vps --url <URL> --token <TOKEN> --activate`
      );
    }
    apiUrl = target.relayUrl;
    publicUrl = target.publicUrl || target.relayUrl;
    adminToken = target.adminToken;
    proxy = target.proxy || "";
  }

  const resp = await relayRequest(apiUrl, adminToken, "POST", "/api/invites", {
    body: { ttl_sec: ttl },
    proxy,
  });
  if (!resp.ok || !resp.data?.ok) {
    throw new Error(`签发协助链接失败 (HTTP ${resp.status}): ${resp.data?.error || resp.raw}`);
  }

  const invite = resp.data;
  let waitResult = null;

  if (opts.wait) {
    const timeoutSec = parseIntInRange(opts.timeout, "--timeout", 5, 3600, 120);
    if (!asJson) {
      printInviteDetails(invite, { mode: actualMode, profile: profileName, publicUrl });
      console.log("");
      console.log(`🟡 正在等待对方连入（超时 ${timeoutSec} 秒）...`);
    } else {
      process.stderr.write(`网页短链: ${invite.web_url}\n正在等待对方连入 (${timeoutSec}s)...\n`);
    }
    waitResult = await waitForAgentConnection(apiUrl, adminToken, {
      proxy,
      timeoutSec,
    });
    if (!asJson) {
      if (waitResult?.connected) {
        const s = waitResult.session || {};
        console.log(
          `🟢 对方已连上: ${s.hostname || "远程电脑"} (${s.os || "?"}/${s.arch || "?"}, 用户: ${s.user || "?"})`
        );
      } else if (waitResult?.timedOut) {
        console.log("⚪ 等待超时，对方暂未连入（链接在有效期内仍可使用）。");
      } else {
        console.log(`⚠️ 等待中断: ${waitResult?.error || "未知原因"}`);
      }
    }
  }

  if (asJson) {
    console.log(
      JSON.stringify(
        {
          ok: true,
          mode: actualMode,
          profile: profileName,
          public_url: publicUrl,
          invite_token: invite.invite_token,
          ttl_sec: invite.ttl_sec,
          expires_at: invite.expires_at,
          web_url: invite.web_url,
          dl_cmd_url: invite.dl_cmd_url,
          ps_cmd: invite.ps_cmd,
          sh_cmd: invite.sh_cmd,
          share_text: invite.share_text,
          ...(waitResult ? { wait_result: waitResult } : {}),
        },
        null,
        2
      )
    );
    return 0;
  }

  if (!opts.wait) {
    printInviteDetails(invite, { mode: actualMode, profile: profileName, publicUrl });
  }
  return 0;
}

async function cmdStart(opts) {
  const asJson = Boolean(opts.json);
  const detach = Boolean(opts.detach);
  const target = resolveActiveTarget({ mode: "lan" });

  const { started, ttl } = await ensureLanStarted(opts, target);

  const resp = await relayRequest(started.localUrl, started.adminToken, "POST", "/api/invites", {
    body: { ttl_sec: ttl },
  });
  if (!resp.ok || !resp.data?.ok) {
    throw new Error(`签发首条协助链接失败 (HTTP ${resp.status}): ${resp.data?.error || resp.raw}`);
  }
  const invite = resp.data;

  if (asJson) {
    console.log(
      JSON.stringify(
        {
          ok: true,
          mode: "lan",
          already_running: Boolean(started.alreadyRunning),
          pid: started.pid,
          host: started.host,
          port: started.port,
          public_url: started.publicUrl,
          detached: true,
          invite: {
            invite_token: invite.invite_token,
            ttl_sec: invite.ttl_sec,
            expires_at: invite.expires_at,
            web_url: invite.web_url,
            dl_cmd_url: invite.dl_cmd_url,
            ps_cmd: invite.ps_cmd,
            sh_cmd: invite.sh_cmd,
            share_text: invite.share_text,
          },
        },
        null,
        2
      )
    );
    return 0;
  }

  console.log(
    started.alreadyRunning
      ? `本地局域网中转已在运行 (PID=${started.pid}, ${started.publicUrl})`
      : `本地局域网中转已启动 (PID=${started.pid}, ${started.publicUrl})`
  );
  printInviteDetails(invite, {
    mode: "lan",
    profile: "lan",
    publicUrl: started.publicUrl,
  });

  if (detach) {
    console.log("");
    console.log("已按 --detach 模式退出，本地局域网中转继续在后台运行。");
    console.log("停止服务请运行: node bin/remote-assist.mjs stop");
    return 0;
  }

  console.log("");
  console.log("🟡 正在监听实时连接状态（按 Ctrl+C 停止本地中转并退出；如需后台常驻请加 --detach）...");

  let wsHandle = null;
  let exiting = false;

  const formatSessionBrief = (ev) => {
    const s = ev?.session || ev || {};
    const hostLabel = s.hostname || "远程电脑";
    const osLabel = [s.os, s.arch].filter(Boolean).join("/") || "未知系统";
    const userLabel = s.user ? `, 用户: ${s.user}` : "";
    const adminLabel =
      s.is_admin === true ? ", 管理员" : s.is_admin === false ? ", 标准用户" : "";
    return `${hostLabel} (${osLabel}${userLabel}${adminLabel})`;
  };

  wsHandle = await Promise.resolve(
    connectAdminWs(started.localUrl, started.adminToken, {
      onEvent(ev) {
        if (!ev || typeof ev !== "object") return;
        const ts = new Date().toLocaleTimeString();
        if (ev.type === "snapshot") {
          const online = (ev.sessions || []).filter((s) => s.status !== "reconnecting");
          if (online.length > 0) {
            console.log(`[${ts}] 🟢 当前已有在线设备: ${formatSessionBrief(online[0])}`);
          } else {
            console.log(`[${ts}] 🟡 已连接中转事件流，等待对方打开链接...`);
          }
          return;
        }
        if (ev.type === "agent_connected") {
          console.log(`[${ts}] 🟢 对方已连上: ${formatSessionBrief(ev)} — 可回到 Antigravity 直接排障！`);
          return;
        }
        if (ev.type === "agent_reconnecting") {
          console.log(
            `[${ts}] 🟠 对方网络波动，正在自动重连（保留 ${Math.round(ev.grace_sec || 300)} 秒）...`
          );
          return;
        }
        if (ev.type === "agent_reconnected") {
          console.log(`[${ts}] 🟢 对方已重新连上: ${formatSessionBrief(ev)}`);
          return;
        }
        if (ev.type === "agent_disconnected") {
          console.log(`[${ts}] ⚪ 会话已断开（${ev.reason_zh || ev.reason || "已断开"}）`);
          return;
        }
        if (ev.type === "invite_created") {
          console.log(`[${ts}] 🟡 已签发新的协助链接（有效 ${ev.ttl_sec || 900} 秒）`);
        }
      },
      onStatus(status) {
        if (status === "reconnecting" && !exiting) {
          const ts = new Date().toLocaleTimeString();
          console.log(`[${ts}] 🟠 正在重连本地中转事件流...`);
        }
      },
      onError(err) {
        if (!exiting) {
          const ts = new Date().toLocaleTimeString();
          console.error(`[${ts}] 事件流提示: ${err?.message || err}`);
        }
      },
    })
  );

  await new Promise((resolve) => {
    const shutdown = async () => {
      if (exiting) return;
      exiting = true;
      console.log("\n正在停止本地局域网中转服务...");
      try {
        wsHandle?.close?.();
      } catch {
        // ignore
      }
      try {
        const sResp = await relayRequest(started.localUrl, started.adminToken, "GET", "/api/sessions", {
          timeoutMs: 2500,
        });
        if (sResp.ok && Array.isArray(sResp.data?.sessions)) {
          for (const s of sResp.data.sessions) {
            if (s?.code) {
              await relayRequest(
                started.localUrl,
                started.adminToken,
                "DELETE",
                `/api/sessions/${encodeURIComponent(s.code)}`,
                { timeoutMs: 2500 }
              ).catch(() => {});
            }
          }
        }
      } catch {
        // best-effort disconnect
      }
      try {
        await stopLocalLan();
      } catch {
        // ignore
      }
      console.log("已安全停止本地中转并退出。");
      resolve();
    };

    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });

  return 0;
}

async function cmdDisconnect(opts) {
  const asJson = Boolean(opts.json);
  const target = resolveActiveTarget(opts.profile ? { profile: opts.profile } : {});
  const conn = await resolveConnectionInfo(target);

  if (!conn.ready) {
    if (asJson) {
      console.log(
        JSON.stringify({
          ok: true,
          disconnected: [],
          message: conn.mode === "lan" ? "本地局域网中转未运行" : "目标服务器未配置",
        })
      );
      return 0;
    }
    console.log(
      conn.mode === "lan"
        ? "本地局域网中转未运行，当前没有在线会话。"
        : "当前服务器配置不完整，无法连接。"
    );
    return 0;
  }

  const codes = [];
  if (opts.code) {
    codes.push(String(opts.code).trim());
  } else {
    const listResp = await relayRequest(conn.apiUrl, conn.adminToken, "GET", "/api/sessions", {
      proxy: conn.proxy,
    });
    if (!listResp.ok) {
      throw new Error(`查询在线会话失败 (HTTP ${listResp.status}): ${listResp.data?.error || listResp.raw}`);
    }
    for (const s of listResp.data?.sessions || []) {
      if (s?.code) codes.push(s.code);
    }
  }

  if (codes.length === 0) {
    if (asJson) {
      console.log(JSON.stringify({ ok: true, disconnected: [], message: "当前没有在线会话" }));
      return 0;
    }
    console.log("当前没有在线的远程会话。");
    return 0;
  }

  const disconnected = [];
  for (const code of codes) {
    const delResp = await relayRequest(
      conn.apiUrl,
      conn.adminToken,
      "DELETE",
      `/api/sessions/${encodeURIComponent(code)}`,
      { proxy: conn.proxy }
    );
    if (!delResp.ok) {
      throw new Error(`断开会话 ${code} 失败 (HTTP ${delResp.status}): ${delResp.data?.error || delResp.raw}`);
    }
    disconnected.push(code);
  }

  if (asJson) {
    console.log(JSON.stringify({ ok: true, disconnected }));
    return 0;
  }
  console.log(`已主动断开远程会话: ${disconnected.join(", ")}`);
  return 0;
}

async function cmdStop(opts) {
  const asJson = Boolean(opts.json);
  const lanStatus = await getLocalLanStatus();
  const runtime = loadRuntimeState();
  const disconnected = [];

  if (lanStatus.running && lanStatus.healthy) {
    const localUrl = lanStatus.localUrl || `http://127.0.0.1:${lanStatus.port}`;
    const token = runtime?.adminToken || runtime?.admin_token || "";
    if (token) {
      try {
        const sResp = await relayRequest(localUrl, token, "GET", "/api/sessions", {
          timeoutMs: 3000,
        });
        if (sResp.ok && Array.isArray(sResp.data?.sessions)) {
          for (const s of sResp.data.sessions) {
            if (s?.code) {
              const d = await relayRequest(
                localUrl,
                token,
                "DELETE",
                `/api/sessions/${encodeURIComponent(s.code)}`,
                { timeoutMs: 3000 }
              ).catch(() => null);
              if (d?.ok) disconnected.push(s.code);
            }
          }
        }
      } catch {
        // best effort
      }
    }
  }

  const stopRes = await stopLocalLan();
  if (asJson) {
    console.log(
      JSON.stringify(
        {
          ok: Boolean(stopRes?.ok !== false),
          stopped: Boolean(stopRes?.stopped),
          pid: stopRes?.pid || null,
          disconnected,
        },
        null,
        2
      )
    );
    return 0;
  }

  if (disconnected.length > 0) {
    console.log(`已先断开在线会话: ${disconnected.join(", ")}`);
  }
  if (stopRes?.stopped) {
    console.log(`已停止本地局域网中转进程 (PID=${stopRes.pid})。`);
  } else {
    console.log("当前没有运行中的本地局域网中转进程。");
  }
  return 0;
}

async function cmdUi(opts) {
  const port = parseIntInRange(opts.port, "--port", 1, 65535, 19440);
  const openBrowser = !Boolean(opts["no-open"]);

  const handle = await startWebConsole({ port, openBrowser });
  console.log(`=== Remote MCP Assist 本地 Web 控制台已启动 ===`);
  console.log(`访问地址: ${handle.url}`);
  console.log("安全说明: 仅监听本机 127.0.0.1，浏览器永不接触管理员密钥，按需启动绝不开机自启。");
  console.log("按 Ctrl+C 关闭控制台。");

  await new Promise((resolve) => {
    let closing = false;
    const shutdown = async () => {
      if (closing) return;
      closing = true;
      console.log("\n正在关闭本地 Web 控制台...");
      try {
        await handle.close?.();
      } catch {
        // ignore
      }
      resolve();
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });

  return 0;
}

async function cmdSetup(opts) {
  console.log(`==============================================`);
  console.log(`  Remote MCP Assist v${APP_VERSION} 交互式安装向导`);
  console.log(`  Antigravity 专属 · 按需启动 · 绝不开机自启`);
  console.log(`==============================================`);
  console.log("");

  const nodeInfo = await Promise.resolve(detectNode());
  const nodeMajor = parseNodeMajor(nodeInfo?.version || process.version);
  const pythonInfo = await Promise.resolve(detectPython());

  console.log(`[环境检查] Node.js: ${nodeInfo?.version || process.version} (${nodeMajor >= 20 ? "正常" : "版本过低，建议 >= 20"})`);
  if (pythonInfo?.ok) {
    console.log(`[环境检查] Python:  ${pythonInfo.version || "正常"} (${pythonInfo.command})`);
  } else {
    console.log(`[环境检查] Python:  未检测到 Python 3.10+（局域网直连需要；自备服务器模式不受影响）`);
    if (pythonInfo?.hint) {
      console.log(`           安装建议: ${pythonInfo.hint}`);
    }
  }
  console.log("");

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: Boolean(process.stdin.isTTY),
  });

  const queuedLines = [];
  const pendingResolvers = [];
  let rlClosed = false;

  rl.on("line", (line) => {
    if (pendingResolvers.length > 0) {
      const resolve = pendingResolvers.shift();
      resolve(line);
    } else {
      queuedLines.push(line);
    }
  });

  rl.on("close", () => {
    rlClosed = true;
    while (pendingResolvers.length > 0) {
      const resolve = pendingResolvers.shift();
      resolve(null);
    }
  });

  const ask = async (promptText, defaultVal = "") => {
    const suffix = defaultVal ? ` [${defaultVal}]` : "";
    process.stdout.write(`${promptText}${suffix}: `);
    let line;
    if (queuedLines.length > 0) {
      line = queuedLines.shift();
      if (!process.stdin.isTTY) {
        process.stdout.write(`${line}\n`);
      }
    } else if (rlClosed) {
      line = null;
      process.stdout.write("\n");
    } else {
      line = await new Promise((resolve) => pendingResolvers.push(resolve));
    }
    const ans = typeof line === "string" ? line.trim() : "";
    return ans || defaultVal;
  };

  try {
    console.log("请选择默认联网方式：");
    console.log("  [1] 局域网 / 虚拟局域网直连（同 Wi-Fi / 办公内网开箱即用；跨公网可配合 Tailscale / ZeroTier）");
    console.log("  [2] 自备服务器（支持域名 https://... 与纯 IP http://IP:19443）");
    console.log("");

    const modeChoice = await ask("输入选项 (1 或 2)", "1");

    if (modeChoice === "2") {
      const profileName = await ask("服务器 Profile 名称", "my-vps");
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(profileName) || profileName === "lan") {
        throw new Error(`Profile 名称不合法或与保留名冲突: ${profileName}`);
      }
      const rawUrl = await ask("服务器地址（如 https://assist.example.com 或 http://203.0.113.10:19443）");
      const relayUrl = normalizeRelayUrl(rawUrl);
      const adminToken = await ask("管理员密钥 RELAY_ADMIN_TOKEN（至少 16 位）");
      if (adminToken.length < 16) {
        throw new Error("管理员密钥长度至少需要 16 位");
      }
      const rawProxy = await ask("可选 HTTP 代理（直接回车跳过，例如 http://127.0.0.1:7890）", "");
      const proxy = validateProxyUrl(rawProxy);

      process.stdout.write("正在测试服务器连通性... ");
      try {
        const probe = await relayRequest(relayUrl, adminToken, "GET", "/api/info", {
          proxy,
          timeoutMs: 6000,
        });
        if (probe.ok) {
          console.log(`成功！（服务端版本 v${probe.data?.version || "?"}）`);
        } else {
          console.log(`收到 HTTP ${probe.status}（${probe.data?.error || "请检查密钥或反代配置"}），配置仍将保存。`);
        }
      } catch (err) {
        console.log(`暂未连通（${err.message}），配置仍将保存，服务器上线后即可直接使用。`);
      }

      upsertProfile(
        profileName,
        {
          mode: "server",
          relay_url: relayUrl,
          admin_token: adminToken,
          ...(proxy ? { proxy } : {}),
        },
        { activate: true }
      );
      console.log(`已保存并激活自备服务器 Profile: ${profileName}`);
    } else {
      const lanData = await Promise.resolve(detectLanCandidates());
      const cands = lanData?.candidates || [];
      if (cands.length > 0) {
        console.log("");
        console.log("检测到本机可用局域网 / 虚拟局域网地址：");
        for (const c of cands) {
          const desc = c.label || `${c.ip} [${formatCategoryLabel(c.category)}] ${c.iface || ""}`.trim();
          console.log(`  - ${desc}`);
        }
      }
      const host = await ask("默认广播 IP（推荐 auto 自动选物理局域网或 Tailscale IP）", "auto");
      const portStr = await ask("本地中转监听端口", "19443");
      const port = parseIntInRange(portStr, "port", 1, 65535, 19443);

      upsertProfile(
        "lan",
        {
          mode: "lan",
          host,
          port,
          invite_ttl_sec: 900,
        },
        { activate: true }
      );
      console.log(`已保存并激活局域网直连配置 (host=${host}, port=${port})。`);
      if (process.platform === "win32") {
        console.log(
          "提示: 若对方首次打不开局域网链接，可右键以「管理员身份运行」PowerShell 执行: .\\scripts\\lan-firewall.ps1 -Action Allow"
        );
      }
    }

    console.log("");
    const installChoice = await ask("是否现在安装/更新 Antigravity 专属插件？(Y/n)", "Y");
    if (!["n", "no"].includes(installChoice.toLowerCase())) {
      await cmdInstallPlugin({ dir: opts["plugin-dir"] || opts.dir });
    } else {
      console.log("已跳过插件安装。稍后可随时运行: node bin/remote-assist.mjs install-plugin");
    }

    console.log("");
    console.log("=== 配置完成，常用入口 ===");
    console.log("1. Antigravity 对话内直接说: 「帮对方修电脑，生成远程协助链接」");
    console.log("2. 打开本地 Web 控制台（灰/黄/绿状态灯 + 桌面通知）: node bin/remote-assist.mjs ui");
    console.log("3. 终端一键发起局域网协助: node bin/remote-assist.mjs start");
  } finally {
    rl.close();
  }

  return 0;
}

async function main() {
  const { positionals, opts } = parseArgs(process.argv.slice(2));

  if (opts.version) {
    console.log(`remote-mcp-assist v${APP_VERSION}`);
    return 0;
  }

  const cmd = (positionals[0] || "").toLowerCase();
  if (!cmd || cmd === "help" || opts.help) {
    printHelp();
    return 0;
  }

  const rest = positionals.slice(1);
  switch (cmd) {
    case "setup":
      return cmdSetup(opts);
    case "ui":
      return cmdUi(opts);
    case "start":
      return cmdStart(opts);
    case "invite":
      return cmdInvite(opts);
    case "status":
      return cmdStatus(opts);
    case "doctor":
      return cmdDoctor(opts);
    case "disconnect":
      return cmdDisconnect(opts);
    case "stop":
      return cmdStop(opts);
    case "profile":
      return cmdProfile(rest, opts);
    case "install-plugin":
      return cmdInstallPlugin(opts);
    default:
      throw new Error(`未知命令: ${cmd}（运行 node bin/remote-assist.mjs --help 查看帮助）`);
  }
}

main()
  .then((code) => {
    process.exitCode = typeof code === "number" ? code : 0;
  })
  .catch((err) => {
    const message = err?.message || String(err);
    if (process.argv.includes("--json")) {
      console.error(JSON.stringify({ ok: false, error: message }));
    } else {
      console.error(`错误: ${message}`);
    }
    process.exitCode = 1;
  });
