/**
 * Cross-platform configuration and runtime state store for Remote MCP Assist v3.0.
 *
 * Manages ~/.remote-mcp-assist/ (overridable via REMOTE_ASSIST_HOME):
 * - config.json: multi-profile config with built-in zero-config "lan" profile
 * - runtime.json: active local LAN relay process metadata
 * - logs/ & downloads/ default directories
 *
 * Pure Node.js ESM, zero dependencies.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_LAN_PORT = 19443;
export const DEFAULT_INVITE_TTL_SEC = 900;
const PROFILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function getAssistHome() {
  const custom = (process.env.REMOTE_ASSIST_HOME || "").trim();
  if (custom) {
    return path.resolve(custom);
  }
  return path.join(os.homedir(), ".remote-mcp-assist");
}

export function getPaths() {
  const home = getAssistHome();
  return {
    home,
    configPath: path.join(home, "config.json"),
    runtimePath: path.join(home, "runtime.json"),
    logsDir: path.join(home, "logs"),
    downloadsDir: path.join(home, "downloads"),
  };
}

export function isPidAlive(pid) {
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === "EPERM");
  }
}

function defaultLanProfile() {
  return {
    mode: "lan",
    host: "auto",
    port: DEFAULT_LAN_PORT,
    invite_ttl_sec: DEFAULT_INVITE_TTL_SEC,
  };
}

function clampPort(raw, fallback = DEFAULT_LAN_PORT) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid port: ${raw} (must be an integer 1-65535)`);
  }
  return n;
}

function clampTtl(raw, fallback = DEFAULT_INVITE_TTL_SEC) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 1 || n > 86400) {
    throw new Error(`Invalid invite_ttl_sec: ${raw} (must be 1-86400)`);
  }
  return Math.floor(n);
}

function normalizeRelayUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error("Server profile requires a non-empty 'relay_url' (http:// or https://).");
  }
  const trimmed = raw.trim().replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    throw new Error(`Invalid relay_url "${trimmed}": ${err.message}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported relay_url protocol "${parsed.protocol}": only http:// and https:// are supported.`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

function normalizeProxy(raw) {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") {
    throw new Error("Invalid 'proxy': must be a string.");
  }
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch (err) {
    throw new Error(`Invalid proxy URL "${trimmed}": ${err.message}`);
  }
  if (parsed.protocol !== "http:") {
    throw new Error(`Only http:// proxies are supported (got ${parsed.protocol}).`);
  }
  return trimmed;
}

function validateAndNormalizeProfile(name, profileObj) {
  if (!profileObj || typeof profileObj !== "object" || Array.isArray(profileObj)) {
    throw new Error("Profile definition must be an object.");
  }
  const rawMode =
    typeof profileObj.mode === "string" && profileObj.mode.trim()
      ? profileObj.mode.trim().toLowerCase()
      : name === "lan"
        ? "lan"
        : "";

  if (rawMode !== "lan" && rawMode !== "server") {
    throw new Error(`Invalid profile mode "${profileObj.mode}": must be "lan" or "server".`);
  }
  if (name === "lan" && rawMode !== "lan") {
    throw new Error('Built-in profile "lan" must have mode "lan".');
  }

  if (rawMode === "lan") {
    const host =
      typeof profileObj.host === "string" && profileObj.host.trim()
        ? profileObj.host.trim()
        : "auto";
    return {
      mode: "lan",
      host,
      port: clampPort(profileObj.port, DEFAULT_LAN_PORT),
      invite_ttl_sec: clampTtl(profileObj.invite_ttl_sec ?? profileObj.inviteTtlSec, DEFAULT_INVITE_TTL_SEC),
    };
  }

  const relayUrl = normalizeRelayUrl(profileObj.relay_url ?? profileObj.relayUrl ?? profileObj.url);
  const rawToken = profileObj.admin_token ?? profileObj.adminToken ?? profileObj.token;
  if (typeof rawToken !== "string" || rawToken.trim().length < 16) {
    throw new Error("Server profile requires 'admin_token' with length >= 16.");
  }
  const proxy = normalizeProxy(profileObj.proxy ?? "");
  const ttl = clampTtl(profileObj.invite_ttl_sec ?? profileObj.inviteTtlSec, DEFAULT_INVITE_TTL_SEC);

  const normalized = {
    mode: "server",
    relay_url: relayUrl,
    admin_token: rawToken.trim(),
    invite_ttl_sec: ttl,
  };
  if (proxy) {
    normalized.proxy = proxy;
  }
  return normalized;
}

function normalizeConfig(raw) {
  const profiles = { lan: defaultLanProfile() };
  const rawProfiles = raw && typeof raw.profiles === "object" && !Array.isArray(raw.profiles)
    ? raw.profiles
    : {};

  for (const [k, v] of Object.entries(rawProfiles)) {
    if (typeof k !== "string" || !PROFILE_NAME_RE.test(k)) continue;
    try {
      profiles[k] = validateAndNormalizeProfile(k, v);
    } catch {
      if (k === "lan") {
        profiles.lan = defaultLanProfile();
      }
    }
  }

  let active = typeof raw?.active_profile === "string" ? raw.active_profile.trim() : "lan";
  if (!active || !Object.prototype.hasOwnProperty.call(profiles, active)) {
    active = "lan";
  }

  return {
    version: 3,
    active_profile: active,
    profiles,
  };
}

function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}`;
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: "utf8", mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmpPath, 0o600);
      } catch {
        // ignore chmod errors on special filesystems
      }
    }
    fs.renameSync(tmpPath, filePath);
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(filePath, 0o600);
      } catch {
        // ignore
      }
    }
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

export function loadConfig() {
  const { configPath } = getPaths();
  if (!fs.existsSync(configPath)) {
    return normalizeConfig(null);
  }
  const text = fs.readFileSync(configPath, "utf8").trim();
  if (!text) {
    return normalizeConfig(null);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(`Failed to parse config file ${configPath}: ${err.message}`);
  }
  return normalizeConfig(parsed);
}

export function saveConfig(cfg) {
  const normalized = normalizeConfig(cfg);
  const { configPath } = getPaths();
  atomicWriteJson(configPath, normalized);
  return normalized;
}

export function upsertProfile(name, profileObj, { activate = false } = {}) {
  if (typeof name !== "string" || !PROFILE_NAME_RE.test(name.trim())) {
    throw new Error(
      `Invalid profile name "${name}": must start with alphanumeric and contain only [A-Za-z0-9._-] (max 64 chars).`
    );
  }
  const cleanName = name.trim();
  const normalizedProfile = validateAndNormalizeProfile(cleanName, profileObj);
  const cfg = loadConfig();
  cfg.profiles[cleanName] = normalizedProfile;
  if (activate) {
    cfg.active_profile = cleanName;
  }
  return saveConfig(cfg);
}

export function removeProfile(name) {
  if (typeof name !== "string" || !name.trim()) {
    throw new Error("Profile name must be a non-empty string.");
  }
  const cleanName = name.trim();
  if (cleanName === "lan") {
    throw new Error('Cannot remove built-in "lan" profile.');
  }
  const cfg = loadConfig();
  if (!Object.prototype.hasOwnProperty.call(cfg.profiles, cleanName)) {
    throw new Error(`Profile "${cleanName}" does not exist.`);
  }
  delete cfg.profiles[cleanName];
  if (cfg.active_profile === cleanName) {
    cfg.active_profile = "lan";
  }
  return saveConfig(cfg);
}

export function setActiveProfile(name) {
  if (typeof name !== "string" || !name.trim()) {
    throw new Error("Profile name must be a non-empty string.");
  }
  const cleanName = name.trim();
  const cfg = loadConfig();
  if (!Object.prototype.hasOwnProperty.call(cfg.profiles, cleanName)) {
    throw new Error(`Profile "${cleanName}" does not exist.`);
  }
  cfg.active_profile = cleanName;
  return saveConfig(cfg);
}

export function loadRuntimeState() {
  const { runtimePath } = getPaths();
  if (!fs.existsSync(runtimePath)) {
    return null;
  }
  try {
    const raw = fs.readFileSync(runtimePath, "utf8").trim();
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function saveRuntimeState(state) {
  const { runtimePath } = getPaths();
  atomicWriteJson(runtimePath, state);
  return state;
}

export function clearRuntimeState() {
  const { runtimePath } = getPaths();
  try {
    if (fs.existsSync(runtimePath)) {
      fs.unlinkSync(runtimePath);
    }
  } catch {
    // ignore
  }
}

function buildLanTarget(source, profileName, profile, override = {}) {
  const runtime = loadRuntimeState();
  const runtimeAlive = Boolean(
    runtime &&
      isPidAlive(runtime.pid) &&
      typeof runtime.adminToken === "string" &&
      runtime.adminToken.length >= 16 &&
      typeof runtime.localUrl === "string" &&
      runtime.localUrl.length > 0
  );

  const overrideHost =
    typeof override.host === "string" && override.host.trim() ? override.host.trim() : null;
  const overridePort =
    override.port !== undefined && override.port !== null && override.port !== ""
      ? Number(override.port)
      : null;
  const overrideTtl =
    override.ttl_sec ?? override.inviteTtlSec ?? override.invite_ttl_sec ?? null;

  const host = overrideHost || (runtimeAlive && runtime.host ? runtime.host : profile.host || "auto");
  const port =
    overridePort && Number.isInteger(overridePort)
      ? overridePort
      : runtimeAlive && runtime.port
        ? runtime.port
        : profile.port || DEFAULT_LAN_PORT;
  const inviteTtlSec =
    overrideTtl !== null && Number.isFinite(Number(overrideTtl))
      ? Math.max(1, Math.min(86400, Math.floor(Number(overrideTtl))))
      : profile.invite_ttl_sec || DEFAULT_INVITE_TTL_SEC;

  const localUrl = runtimeAlive ? runtime.localUrl.replace(/\/+$/, "") : null;
  const publicUrl = runtimeAlive && runtime.publicUrl ? runtime.publicUrl.replace(/\/+$/, "") : null;

  return {
    source,
    mode: "lan",
    profileName: profileName || "lan",
    relayUrl: localUrl,
    localUrl,
    publicUrl,
    adminToken: runtimeAlive ? runtime.adminToken : null,
    proxy: "",
    host,
    port,
    inviteTtlSec,
    runtime: runtimeAlive ? runtime : null,
    runtimeAlive,
  };
}

function buildServerTarget(source, profileName, profile, override = {}) {
  const relayUrl = profile.relay_url.replace(/\/+$/, "");
  const overrideTtl =
    override.ttl_sec ?? override.inviteTtlSec ?? override.invite_ttl_sec ?? null;
  const inviteTtlSec =
    overrideTtl !== null && Number.isFinite(Number(overrideTtl))
      ? Math.max(1, Math.min(86400, Math.floor(Number(overrideTtl))))
      : profile.invite_ttl_sec || DEFAULT_INVITE_TTL_SEC;

  return {
    source,
    mode: "server",
    profileName,
    relayUrl,
    localUrl: null,
    publicUrl: relayUrl,
    adminToken: profile.admin_token,
    proxy: profile.proxy || (process.env.RELAY_PROXY || "").trim(),
    host: null,
    port: null,
    inviteTtlSec,
    runtime: null,
    runtimeAlive: false,
  };
}

export function resolveActiveTarget(override = {}) {
  const opts = override && typeof override === "object" ? override : {};
  const overrideProfile = typeof opts.profile === "string" ? opts.profile.trim() : "";
  const rawMode = typeof opts.mode === "string" ? opts.mode.trim().toLowerCase() : "";
  const overrideMode = rawMode === "lan" || rawMode === "server" ? rawMode : "";
  const hasExplicitOverride = Boolean(overrideProfile) || Boolean(overrideMode);

  const envUrl = (process.env.RELAY_URL || "").trim().replace(/\/+$/, "");
  const envToken = (process.env.RELAY_ADMIN_TOKEN || "").trim();
  const envProxy = (process.env.RELAY_PROXY || "").trim();

  // Priority 1: Explicit RELAY_URL + RELAY_ADMIN_TOKEN env vars (when no explicit override.mode / override.profile)
  if (!hasExplicitOverride && envUrl && envToken) {
    const overrideTtl = opts.ttl_sec ?? opts.inviteTtlSec ?? opts.invite_ttl_sec ?? null;
    const inviteTtlSec =
      overrideTtl !== null && Number.isFinite(Number(overrideTtl))
        ? Math.max(1, Math.min(86400, Math.floor(Number(overrideTtl))))
        : DEFAULT_INVITE_TTL_SEC;
    return {
      source: "env",
      mode: "server",
      profileName: null,
      relayUrl: envUrl,
      localUrl: null,
      publicUrl: envUrl,
      adminToken: envToken,
      proxy: envProxy,
      host: null,
      port: null,
      inviteTtlSec,
      runtime: null,
      runtimeAlive: false,
    };
  }

  const cfg = loadConfig();

  // Priority 2a: Explicit override.profile
  if (overrideProfile) {
    const prof = cfg.profiles[overrideProfile];
    if (!prof) {
      throw new Error(`Profile "${overrideProfile}" does not exist.`);
    }
    return prof.mode === "lan"
      ? buildLanTarget("override_profile", overrideProfile, prof, opts)
      : buildServerTarget("override_profile", overrideProfile, prof, opts);
  }

  // Priority 2b: Explicit override.mode
  if (overrideMode === "lan") {
    return buildLanTarget("override_mode", "lan", cfg.profiles.lan || defaultLanProfile(), opts);
  }
  if (overrideMode === "server") {
    const activeProf = cfg.profiles[cfg.active_profile];
    if (activeProf && activeProf.mode === "server") {
      return buildServerTarget("override_mode", cfg.active_profile, activeProf, opts);
    }
    for (const [pName, prof] of Object.entries(cfg.profiles)) {
      if (prof && prof.mode === "server") {
        return buildServerTarget("override_mode", pName, prof, opts);
      }
    }
    if (envUrl && envToken) {
      return {
        source: "env",
        mode: "server",
        profileName: null,
        relayUrl: envUrl,
        localUrl: null,
        publicUrl: envUrl,
        adminToken: envToken,
        proxy: envProxy,
        host: null,
        port: null,
        inviteTtlSec: DEFAULT_INVITE_TTL_SEC,
        runtime: null,
        runtimeAlive: false,
      };
    }
    return {
      source: "override_mode",
      mode: "server",
      profileName: null,
      relayUrl: null,
      localUrl: null,
      publicUrl: null,
      adminToken: null,
      proxy: "",
      host: null,
      port: null,
      inviteTtlSec: DEFAULT_INVITE_TTL_SEC,
      runtime: null,
      runtimeAlive: false,
    };
  }

  // Priority 3: config.active_profile
  const activeName = cfg.active_profile || "lan";
  const activeProf = cfg.profiles[activeName] || defaultLanProfile();
  return activeProf.mode === "lan"
    ? buildLanTarget("config", activeName, activeProf, opts)
    : buildServerTarget("config", activeName, activeProf, opts);
}
