/**
 * Network interface classification, private-host detection, and port allocation.
 *
 * Distinguishes:
 * - "lan": physical Wi-Fi / Ethernet RFC1918 LAN addresses (recommended default)
 * - "vpn": Tailscale (100.64.0.0/10), ZeroTier, WireGuard, TUN/TAP virtual LANs
 * - "virtual": WSL, Hyper-V, Docker, VMware, VirtualBox, proxy TUN adapters
 *
 * Pure Node.js ESM, zero dependencies.
 */

import dgram from "node:dgram";
import net from "node:net";
import os from "node:os";

const VPN_IFACE_RE =
  /tailscale|zerotier|\bzt[a-z0-9]+|wireguard|\bwg\d*\b|\butun\d*\b|\btun\d*\b|\btap\d*\b|openvpn|nordlynx|headscale|nebula|easytier/i;
const VIRTUAL_IFACE_RE =
  /wsl|hyper-v|vethernet|default switch|docker|\bbr-[0-9a-f]+\b|\bveth|vmware|vmnet|virtualbox|vbox|virbr|podman|multipass|loopback|npcap|bluetooth|clash|mihomo|sing-box|wintun|v2ray|nekobox/i;
const PREFERRED_LAN_IFACE_RE =
  /wi-?fi|wlan|ethernet|以太网|无线|本地连接|^en\d+$|^eth\d+$|^wl[a-z0-9]+$|^enp[a-z0-9]+$/i;

function parseIpv4Octets(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isTailscaleCgnat(octets) {
  return octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127;
}

function isRfc1918(octets) {
  if (octets[0] === 10) return true;
  if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
  if (octets[0] === 192 && octets[1] === 168) return true;
  return false;
}

function isBenchmarkProxyNet(octets) {
  // 198.18.0.0/15 is commonly used by fake-IP proxy TUN adapters (Clash/Mihomo/sing-box)
  return octets[0] === 198 && (octets[1] === 18 || octets[1] === 19);
}

export function isPrivateHost(hostname) {
  if (typeof hostname !== "string") return false;
  let host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return false;

  // Strip IPv6 zone index if present (e.g., fe80::1%eth0)
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }

  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".lan")) {
    return true;
  }

  // IPv4-mapped IPv6 (e.g., ::ffff:192.168.1.5)
  if (host.startsWith("::ffff:")) {
    const mapped = host.slice("::ffff:".length);
    if (net.isIPv4(mapped)) {
      return isPrivateHost(mapped);
    }
  }

  const octets = parseIpv4Octets(host);
  if (octets) {
    if (octets[0] === 127) return true; // loopback 127.0.0.0/8
    if (octets[0] === 0) return true; // 0.0.0.0/8
    if (octets[0] === 169 && octets[1] === 254) return true; // link-local 169.254.0.0/16
    if (isRfc1918(octets)) return true; // RFC1918
    if (isTailscaleCgnat(octets)) return true; // CGNAT / Tailscale 100.64.0.0/10
    return false;
  }

  if (net.isIPv6(host)) {
    if (host === "::1" || host === "::") return true;
    const firstHextet = parseInt(host.split(":")[0] || "0", 16);
    if (!Number.isNaN(firstHextet)) {
      // fc00::/7 (Unique Local Address)
      if ((firstHextet & 0xfe00) === 0xfc00) return true;
      // fe80::/10 (Link-local)
      if ((firstHextet & 0xffc0) === 0xfe80) return true;
    }
  }

  return false;
}

function probeUdpRouteIp(remoteIp = "223.5.5.5", remotePort = 53, timeoutMs = 250) {
  return new Promise((resolve) => {
    let settled = false;
    let sock = null;
    const finish = (ip) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (sock) {
        try {
          sock.close();
        } catch {
          // ignore
        }
      }
      resolve(ip);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);
    try {
      sock = dgram.createSocket("udp4");
      sock.once("error", () => finish(null));
      sock.connect(remotePort, remoteIp, () => {
        try {
          const addr = sock.address();
          const ip = addr && typeof addr.address === "string" ? addr.address : null;
          finish(ip && ip !== "0.0.0.0" && !ip.startsWith("127.") ? ip : null);
        } catch {
          finish(null);
        }
      });
    } catch {
      finish(null);
    }
  });
}

function classifyCandidate(iface, ip) {
  const octets = parseIpv4Octets(ip);
  if (!octets) return "virtual";

  // Fake-IP proxy TUN ranges are always virtual
  if (isBenchmarkProxyNet(octets)) {
    return "virtual";
  }

  // Tailscale CGNAT 100.64.0.0/10 is always classified as vpn (unless explicitly a proxy TUN)
  if (isTailscaleCgnat(octets)) {
    if (/clash|mihomo|sing-box|v2ray|nekobox/i.test(iface)) {
      return "virtual";
    }
    return "vpn";
  }

  // Virtual hypervisor/container adapters
  if (VIRTUAL_IFACE_RE.test(iface)) {
    return "virtual";
  }

  // Named VPN / virtual LAN adapters (Tailscale, ZeroTier, WireGuard, OpenVPN, etc.)
  if (VPN_IFACE_RE.test(iface)) {
    return "vpn";
  }

  return "lan";
}

function buildLabel(ip, iface, category, isDefaultRoute) {
  const octets = parseIpv4Octets(ip);
  if (category === "lan") {
    const routeTag = isDefaultRoute ? " · 默认出口" : "";
    return `${ip} (局域网 · ${iface}${routeTag})`;
  }
  if (category === "vpn") {
    const isTailscale = (octets && isTailscaleCgnat(octets)) || /tailscale/i.test(iface);
    const kind = isTailscale ? "Tailscale / 虚拟局域网" : "虚拟局域网";
    return `${ip} (${kind} · ${iface})`;
  }
  return `${ip} (虚拟网卡 · ${iface})`;
}

export async function detectLanCandidates() {
  let defaultRouteIp = await probeUdpRouteIp("223.5.5.5", 53, 250);
  if (!defaultRouteIp) {
    defaultRouteIp = await probeUdpRouteIp("1.1.1.1", 53, 250);
  }

  const ifaces = os.networkInterfaces();
  const byIp = new Map();
  const categoryRank = { lan: 0, vpn: 1, virtual: 2 };

  for (const [ifaceName, addrs] of Object.entries(ifaces)) {
    if (!Array.isArray(addrs)) continue;
    for (const addr of addrs) {
      if (!addr) continue;
      const isV4 = addr.family === "IPv4" || addr.family === 4;
      if (!isV4 || addr.internal) continue;
      const ip = String(addr.address || "").trim();
      const octets = parseIpv4Octets(ip);
      if (!octets) continue;
      // Exclude loopback, unspecified, and APIPA link-local
      if (octets[0] === 127 || octets[0] === 0) continue;
      if (octets[0] === 169 && octets[1] === 254) continue;

      const category = classifyCandidate(ifaceName, ip);
      const isDefaultRoute = Boolean(defaultRouteIp && ip === defaultRouteIp);
      const item = {
        ip,
        iface: ifaceName,
        category,
        label: buildLabel(ip, ifaceName, category, isDefaultRoute),
        _isDefaultRoute: isDefaultRoute,
        _isPreferredName: PREFERRED_LAN_IFACE_RE.test(ifaceName),
        _isRfc1918: isRfc1918(octets),
        _isTailscale: isTailscaleCgnat(octets) || /tailscale/i.test(ifaceName),
      };

      const prev = byIp.get(ip);
      if (!prev || categoryRank[item.category] < categoryRank[prev.category]) {
        byIp.set(ip, item);
      }
    }
  }

  const sorted = Array.from(byIp.values()).sort((a, b) => {
    const cr = categoryRank[a.category] - categoryRank[b.category];
    if (cr !== 0) return cr;

    if (a.category === "lan") {
      if (a._isDefaultRoute !== b._isDefaultRoute) return a._isDefaultRoute ? -1 : 1;
      if (a._isRfc1918 !== b._isRfc1918) return a._isRfc1918 ? -1 : 1;
      if (a._isPreferredName !== b._isPreferredName) return a._isPreferredName ? -1 : 1;
    } else if (a.category === "vpn") {
      if (a._isTailscale !== b._isTailscale) return a._isTailscale ? -1 : 1;
    }

    return a.ip.localeCompare(b.ip);
  });

  const candidates = sorted.map(({ ip, iface, category, label }) => ({
    ip,
    iface,
    category,
    label,
  }));

  const lanFirst = candidates.find((c) => c.category === "lan");
  const vpnFirst = candidates.find((c) => c.category === "vpn");
  const recommended = lanFirst?.ip || vpnFirst?.ip || candidates[0]?.ip || null;

  return {
    recommended,
    candidates,
  };
}

function tryBindPort(host, port) {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", (err) => {
      reject(err);
    });
    server.listen({ host, port, exclusive: true }, () => {
      const addr = server.address();
      const boundPort = addr && typeof addr === "object" ? addr.port : port;
      server.close(() => resolve(boundPort));
    });
  });
}

export async function findAvailablePort(host = "127.0.0.1", preferredPort = 19443) {
  const portNum = Number(preferredPort);
  if (Number.isInteger(portNum) && portNum > 0 && portNum <= 65535) {
    try {
      return await tryBindPort(host, portNum);
    } catch {
      // Preferred port unavailable; fall back to ephemeral port 0
    }
  }
  return tryBindPort(host, 0);
}
