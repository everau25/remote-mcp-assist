#!/usr/bin/env python3
"""Zero-dependency asyncio HTTP + RFC 6455 WebSocket relay server (v3.0 Universal Edition).

Runs with Python 3.10+ stdlib only (~28 MB RAM) across:
- LAN / Virtual LAN (Tailscale / ZeroTier) directly on the helper's machine
- Self-hosted VPS with a domain (behind Caddy / Nginx / Cloudflare TLS)
- Self-hosted VPS by pure IPv4/IPv6 (direct HTTP/WS)

Core guarantees (inherited from v2.1):
- Strict 1-to-1 anti-cross-talk: new ?invite= kicks prior sessions & revokes other invites
- Per-IP anti-scan rate limiting (429 + Retry-After) on public onboarding & /ws/agent endpoints
- Dirty system proxy auto-bypass in /dl/{token}.cmd (direct-first on LAN/Tailscale)
- One-time invite tokens (default 15m TTL) + unlimited ?lease= with 5m grace reconnect
- Preview-safe onboarding endpoints (/s/, /dl/*.cmd, /go/, /sh/) that never burn invites
- Live /ws/admin event stream (snapshot, invite_created, agent_*, task_*)
- Full tool whitelist (run_command, job_status, job_cancel, edit_file, chunked files, quick_diagnose, ...)
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import signal
import struct
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

ALLOWED_TOOLS = frozenset(
    {
        "run_command",
        "job_status",
        "job_cancel",
        "read_file",
        "write_file",
        "edit_file",
        "file_read_chunk",
        "file_write_chunk",
        "list_dir",
        "system_info",
        "quick_diagnose",
    }
)

INVITE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

MAX_HTTP_HEADER_BYTES = 65536
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_WS_FRAME_BYTES = 2 * 1024 * 1024   # 2 MiB single-frame cap
MAX_WS_MESSAGE_BYTES = 4 * 1024 * 1024 # 4 MiB reassembled message cap
MAX_STORED_INVITES = 200
MAX_ADMIN_WS_CLIENTS = 20
MAX_TRACKED_SCAN_IPS = 4096

HTTP_READ_TIMEOUT_SEC = 15.0
WS_REGISTER_TIMEOUT_SEC = 15.0
WS_PING_INTERVAL_SEC = 45.0
WS_IDLE_TIMEOUT_SEC = 90.0

DEFAULT_INVITE_TTL_SEC = 900    # 15 minutes (unused invite only)
MIN_INVITE_TTL_SEC = 1
MAX_INVITE_TTL_SEC = 86400
DEFAULT_LEASE_GRACE_SEC = 300.0 # 5 minutes reconnect grace on network drop

DEFAULT_SCAN_LIMIT = 20
DEFAULT_SCAN_WINDOW_SEC = 60.0
DEFAULT_SCAN_BAN_SEC = 300.0

DEFAULT_INVOKE_TIMEOUT_SEC = 45.0
MIN_INVOKE_TIMEOUT_SEC = 5.0
MAX_INVOKE_TIMEOUT_SEC = 80.0

DISCONNECT_REASON_ZH = {
    "colleague_closed": "对方已主动断开",
    "admin_kicked": "已主动断开",
    "replaced_by_new_session": "已切换为新连接",
    "lost_connection": "对方网络中断超时",
    "server_shutdown": "中转服务重启",
}

HTTP_REASON_PHRASES = {
    101: "Switching Protocols",
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    410: "Gone",
    413: "Payload Too Large",
    426: "Upgrade Required",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}

SERVER_VERSION = "3.0.0"
PRIVATE_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
ULA_IPV6_NET = ipaddress.ip_network("fc00::/7")
SAFE_HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,255}$")

logger = logging.getLogger("remote-mcp-relay")


def default_template_dir() -> str:
    """Resolve probe template directory relative to repo root, falling back to /opt."""
    repo_probe = Path(__file__).resolve().parent.parent / "probe"
    if (repo_probe / "helper.ps1").is_file() or (repo_probe / "helper.py").is_file():
        return str(repo_probe)
    return "/opt/remote-mcp-assist/templates"


def is_private_or_local_url(url: str) -> bool:
    """Return True for RFC1918 LAN, CGNAT/Tailscale (100.64/10), loopback, or .local hosts."""
    try:
        host = (urlsplit(url).hostname or "").strip().lower()
    except ValueError:
        return False
    if not host:
        return False
    if host == "localhost" or host.endswith(".local") or host.endswith(".lan"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in PRIVATE_IPV4_NETS)
    return ip.is_loopback or ip.is_link_local or (ip in ULA_IPV6_NET)


def to_ws_agent_url(public_url: str) -> str:
    base = public_url.rstrip("/")
    if base.startswith("https://"):
        ws_base = "wss://" + base[len("https://") :]
    elif base.startswith("http://"):
        ws_base = "ws://" + base[len("http://") :]
    else:
        ws_base = base
    return f"{ws_base}/ws/agent"


def build_ps_cmd(public_url: str, token: str) -> str:
    return f"irm {public_url}/go/{token} | iex"


def build_sh_cmd(public_url: str, token: str) -> str:
    if is_private_or_local_url(public_url):
        return f"curl -fsSL --noproxy '*' {public_url}/sh/{token} | python3 -"
    return f"curl -fsSL {public_url}/sh/{token} | python3 -"


@dataclass(frozen=True)
class RelayConfig:
    host: str
    port: int
    admin_token: str
    max_sessions: int
    public_url: str = ""
    template_dir: str = field(default_factory=default_template_dir)
    invite_ttl_sec: int = DEFAULT_INVITE_TTL_SEC
    lease_grace_sec: float = DEFAULT_LEASE_GRACE_SEC
    scan_limit: int = DEFAULT_SCAN_LIMIT
    scan_window_sec: float = DEFAULT_SCAN_WINDOW_SEC
    scan_ban_sec: float = DEFAULT_SCAN_BAN_SEC
    ws_ping_interval: float = WS_PING_INTERVAL_SEC
    ws_idle_timeout: float = WS_IDLE_TIMEOUT_SEC
    trust_proxy: str = "auto"

    @property
    def trust_proxy_enabled(self) -> bool:
        mode = (self.trust_proxy or "auto").strip().lower()
        if mode == "true":
            return True
        if mode == "false":
            return False
        return self.host in ("127.0.0.1", "::1", "localhost")

    @property
    def effective_public_url(self) -> str:
        cleaned = self.public_url.strip().rstrip("/")
        if cleaned:
            return cleaned
        host = "127.0.0.1" if self.host in ("0.0.0.0", "::", "") else self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}"

    def resolve_public_url_for_request(self, headers: dict[str, str]) -> str:
        cleaned = self.public_url.strip().rstrip("/")
        if cleaned:
            return cleaned
        req_host = headers.get("host", "").strip()
        if req_host and SAFE_HOST_HEADER_RE.match(req_host):
            scheme = "http"
            if self.trust_proxy_enabled:
                xfp = headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
                if xfp in ("http", "https"):
                    scheme = xfp
            return f"{scheme}://{req_host}"
        return self.effective_public_url

    @property
    def ws_agent_url(self) -> str:
        return to_ws_agent_url(self.effective_public_url)


def load_config(env: dict[str, str] | None = None) -> RelayConfig:
    source = os.environ if env is None else env

    host = source.get("RELAY_HOST", "127.0.0.1").strip() or "127.0.0.1"

    raw_port = source.get("RELAY_PORT", "19443").strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError(f"Invalid RELAY_PORT: {raw_port!r}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"RELAY_PORT out of range (1-65535): {port}")

    admin_token = source.get("RELAY_ADMIN_TOKEN", "")
    if not admin_token or len(admin_token) < 16:
        raise ValueError(
            "RELAY_ADMIN_TOKEN must be set and at least 16 characters long"
        )

    raw_max = source.get("RELAY_MAX_SESSIONS", "20").strip()
    try:
        max_sessions = int(raw_max)
    except ValueError as exc:
        raise ValueError(f"Invalid RELAY_MAX_SESSIONS: {raw_max!r}") from exc
    if max_sessions < 1:
        raise ValueError(f"RELAY_MAX_SESSIONS must be >= 1: {max_sessions}")

    public_url = source.get("RELAY_PUBLIC_URL", "").strip().rstrip("/")
    if public_url and not (
        public_url.startswith("http://") or public_url.startswith("https://")
    ):
        raise ValueError(
            f"RELAY_PUBLIC_URL must start with http:// or https://: {public_url!r}"
        )

    template_dir = (
        source.get("RELAY_TEMPLATE_DIR", "").strip() or default_template_dir()
    )

    raw_trust = source.get("RELAY_TRUST_PROXY", "auto").strip().lower() or "auto"
    if raw_trust in ("1", "yes", "on"):
        raw_trust = "true"
    elif raw_trust in ("0", "no", "off"):
        raw_trust = "false"
    if raw_trust not in ("auto", "true", "false"):
        raise ValueError(
            f"RELAY_TRUST_PROXY must be auto, true, or false: {raw_trust!r}"
        )

    raw_ttl = source.get("RELAY_INVITE_TTL_SEC", str(DEFAULT_INVITE_TTL_SEC)).strip()
    try:
        invite_ttl_sec = int(raw_ttl)
    except ValueError as exc:
        raise ValueError(f"Invalid RELAY_INVITE_TTL_SEC: {raw_ttl!r}") from exc
    if not (MIN_INVITE_TTL_SEC <= invite_ttl_sec <= MAX_INVITE_TTL_SEC):
        raise ValueError(
            f"RELAY_INVITE_TTL_SEC out of range ({MIN_INVITE_TTL_SEC}-{MAX_INVITE_TTL_SEC}): {invite_ttl_sec}"
        )

    raw_grace = source.get(
        "RELAY_LEASE_GRACE_SEC", str(int(DEFAULT_LEASE_GRACE_SEC))
    ).strip()
    try:
        lease_grace_sec = float(raw_grace)
    except ValueError as exc:
        raise ValueError(f"Invalid RELAY_LEASE_GRACE_SEC: {raw_grace!r}") from exc
    if lease_grace_sec <= 0 or lease_grace_sec != lease_grace_sec:
        raise ValueError(f"RELAY_LEASE_GRACE_SEC must be > 0: {lease_grace_sec}")

    raw_scan_limit = source.get(
        "RELAY_SCAN_LIMIT", str(DEFAULT_SCAN_LIMIT)
    ).strip()
    try:
        scan_limit = int(raw_scan_limit)
    except ValueError as exc:
        raise ValueError(f"Invalid RELAY_SCAN_LIMIT: {raw_scan_limit!r}") from exc
    if scan_limit < 1:
        raise ValueError(f"RELAY_SCAN_LIMIT must be >= 1: {scan_limit}")

    raw_scan_window = source.get(
        "RELAY_SCAN_WINDOW_SEC", str(int(DEFAULT_SCAN_WINDOW_SEC))
    ).strip()
    try:
        scan_window_sec = float(raw_scan_window)
    except ValueError as exc:
        raise ValueError(
            f"Invalid RELAY_SCAN_WINDOW_SEC: {raw_scan_window!r}"
        ) from exc
    if scan_window_sec <= 0 or scan_window_sec != scan_window_sec:
        raise ValueError(
            f"RELAY_SCAN_WINDOW_SEC must be > 0: {scan_window_sec}"
        )

    raw_scan_ban = source.get(
        "RELAY_SCAN_BAN_SEC", str(int(DEFAULT_SCAN_BAN_SEC))
    ).strip()
    try:
        scan_ban_sec = float(raw_scan_ban)
    except ValueError as exc:
        raise ValueError(f"Invalid RELAY_SCAN_BAN_SEC: {raw_scan_ban!r}") from exc
    if scan_ban_sec <= 0 or scan_ban_sec != scan_ban_sec:
        raise ValueError(f"RELAY_SCAN_BAN_SEC must be > 0: {scan_ban_sec}")

    return RelayConfig(
        host=host,
        port=port,
        admin_token=admin_token,
        max_sessions=max_sessions,
        public_url=public_url,
        template_dir=template_dir,
        invite_ttl_sec=invite_ttl_sec,
        lease_grace_sec=lease_grace_sec,
        scan_limit=scan_limit,
        scan_window_sec=scan_window_sec,
        scan_ban_sec=scan_ban_sec,
        trust_proxy=raw_trust,
    )


def clamp_timeout(raw_timeout: Any) -> float:
    if raw_timeout is None:
        return DEFAULT_INVOKE_TIMEOUT_SEC
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
        raise ValueError("timeout_sec must be a number")
    val = float(raw_timeout)
    if val != val:  # NaN check
        raise ValueError("timeout_sec must be a finite number")
    return max(MIN_INVOKE_TIMEOUT_SEC, min(MAX_INVOKE_TIMEOUT_SEC, val))


def parse_invite_ttl(raw_ttl: Any, default_ttl: int) -> int:
    if raw_ttl is None:
        return default_ttl
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (int, float)):
        raise ValueError("ttl_sec must be a number")
    val = int(raw_ttl)
    if val < MIN_INVITE_TTL_SEC or val > MAX_INVITE_TTL_SEC:
        raise ValueError(
            f"ttl_sec must be between {MIN_INVITE_TTL_SEC} and {MAX_INVITE_TTL_SEC}"
        )
    return val


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_iso_utc(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def utc_now_iso() -> str:
    return format_iso_utc(utc_now())


def sanitize_meta(value: Any, max_len: int = 512) -> str:
    if value is None:
        return ""
    text = str(value)
    if len(text) > max_len:
        return text[:max_len]
    return text


def compute_ws_accept(ws_key: str) -> str:
    digest = hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def unmask_payload(payload: bytes, mask_key: bytes) -> bytes:
    n = len(payload)
    if n == 0:
        return b""
    full_mask = (mask_key * ((n + 3) // 4))[:n]
    return (
        int.from_bytes(payload, "big") ^ int.from_bytes(full_mask, "big")
    ).to_bytes(n, "big")


def encode_ws_frame(opcode: int, payload: bytes = b"", fin: bool = True) -> bytes:
    first_byte = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = bytes((first_byte, length))
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first_byte, 126, length)
    else:
        header = struct.pack("!BBQ", first_byte, 127, length)
    return header + payload


async def read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    """Read exactly n bytes without hitting StreamReader._limit pause deadlocks."""
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = await reader.read(min(remaining, 65536))
        if not chunk:
            raise asyncio.IncompleteReadError(b"".join(chunks), n)
        chunks.append(chunk)
        remaining -= len(chunk)
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def build_share_text(web_url: str, ps_cmd: str, ttl_sec: int) -> str:
    ttl_min = max(1, round(ttl_sec / 60))
    return (
        f"请点开下面链接启动远程协助（{ttl_min}分钟内有效，连上后不限时，弄完关掉窗口即断开）：\n"
        f"{web_url}\n\n"
        f"或按 Win+R 输入 powershell 回车后粘贴运行：\n"
        f"{ps_cmd}"
    )


def render_onboarding_html(
    public_url: str, token: str, ttl_sec: int
) -> str:
    dl_url = f"{public_url}/dl/{token}.cmd"
    ps_cmd = build_ps_cmd(public_url, token)
    sh_cmd = build_sh_cmd(public_url, token)
    ttl_min = max(1, round(ttl_sec / 60))

    esc_dl = html.escape(dl_url, quote=True)
    esc_ps = html.escape(ps_cmd, quote=True)
    esc_sh = html.escape(sh_cmd, quote=True)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>远程协助</title>
<style>
  :root {{
    --bg: #f4f7fb;
    --card: #ffffff;
    --text: #1b2430;
    --muted: #5c6878;
    --primary: #1677ff;
    --primary-hover: #0e5fd8;
    --border: #dfe6f0;
    --code-bg: #0f172a;
    --code-fg: #e2e8f0;
    --ok: #16a34a;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px 16px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
    background: var(--bg); color: var(--text);
    display: flex; justify-content: center; align-items: flex-start; min-height: 100vh;
  }}
  .card {{
    width: 100%; max-width: 560px; background: var(--card);
    border: 1px solid var(--border); border-radius: 16px;
    padding: 28px 24px; box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
  }}
  h1 {{ margin: 0 0 8px; font-size: 22px; }}
  .sub {{ margin: 0 0 20px; color: var(--muted); font-size: 14px; line-height: 1.6; }}
  .notice {{
    display: none; background: #fff7ed; border: 1px solid #fed7aa; color: #9a3412;
    padding: 10px 12px; border-radius: 10px; font-size: 13px; margin-bottom: 16px; line-height: 1.5;
  }}
  .tabs {{ display: flex; gap: 8px; margin-bottom: 18px; }}
  .tab {{
    flex: 1; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border);
    background: #f8fafc; color: var(--muted); font-size: 14px; font-weight: 600; cursor: pointer;
  }}
  .tab.active {{ background: #eef5ff; border-color: var(--primary); color: var(--primary); }}
  .panel {{ display: none; }}
  .panel.active {{ display: block; }}
  .btn-primary {{
    display: block; width: 100%; text-align: center; text-decoration: none;
    background: var(--primary); color: #fff; font-size: 16px; font-weight: 600;
    padding: 14px 18px; border-radius: 12px; border: none; cursor: pointer;
  }}
  .btn-primary:hover {{ background: var(--primary-hover); }}
  .step-tip {{ margin: 10px 0 20px; font-size: 13px; color: var(--muted); line-height: 1.6; }}
  .divider {{
    text-align: center; color: var(--muted); font-size: 12px; margin: 18px 0 12px;
    border-top: 1px solid var(--border); padding-top: 12px;
  }}
  .cmd-box {{
    background: var(--code-bg); color: var(--code-fg); padding: 12px 14px;
    border-radius: 10px; font-family: Consolas, Menlo, monospace; font-size: 13px;
    word-break: break-all; line-height: 1.5;
  }}
  .btn-copy {{
    margin-top: 10px; width: 100%; padding: 10px 14px; border-radius: 10px;
    border: 1px solid var(--border); background: #fff; color: var(--text);
    font-size: 14px; font-weight: 600; cursor: pointer;
  }}
  .btn-copy:hover {{ background: #f8fafc; }}
  .btn-copy.copied {{ border-color: var(--ok); color: var(--ok); }}
  .footer {{
    margin-top: 22px; padding-top: 14px; border-top: 1px solid var(--border);
    font-size: 12px; color: var(--muted); line-height: 1.6;
  }}
</style>
</head>
<body>
<div class="card">
  <h1>远程协助</h1>
  <p class="sub">点下面按钮即可连上远程协助，弄完关掉窗口自动断开。</p>
  <div id="wx-notice" class="notice">如当前页面无法下载，请点右上角「在默认浏览器打开」，或直接复制下方命令运行。</div>
  <div class="tabs">
    <button id="tab-win" class="tab active" type="button" onclick="showTab('win')">Windows</button>
    <button id="tab-unix" class="tab" type="button" onclick="showTab('unix')">macOS / Linux</button>
  </div>
  <div id="panel-win" class="panel active">
    <a class="btn-primary" href="{esc_dl}" download="remote-assist.cmd">下载并双击运行（remote-assist.cmd）</a>
    <p class="step-tip">双击运行后只会出现一个提示窗口，保持打开即可，弄完关掉窗口即自动断开。</p>
    <div class="divider">或直接复制命令（按 Win+R 输入 powershell 回车后粘贴）</div>
    <div id="cmd-win" class="cmd-box">{esc_ps}</div>
    <button id="copy-win" class="btn-copy" type="button" onclick="copyText('cmd-win','copy-win')">复制命令</button>
  </div>
  <div id="panel-unix" class="panel">
    <p class="step-tip" style="margin-top:0">打开终端，粘贴下面命令并回车即可：</p>
    <div id="cmd-unix" class="cmd-box">{esc_sh}</div>
    <button id="copy-unix" class="btn-copy" type="button" onclick="copyText('cmd-unix','copy-unix')">复制命令</button>
  </div>
  <div class="footer">
    一次性链接（未连接前 {ttl_min} 分钟内有效，连上后不限时）；不含截屏，进度实时可见，关掉窗口即刻断开。
  </div>
</div>
<script>
function showTab(mode) {{
  var isWin = (mode === 'win');
  document.getElementById('tab-win').classList.toggle('active', isWin);
  document.getElementById('tab-unix').classList.toggle('active', !isWin);
  document.getElementById('panel-win').classList.toggle('active', isWin);
  document.getElementById('panel-unix').classList.toggle('active', !isWin);
}}
function copyText(srcId, btnId) {{
  var text = document.getElementById(srcId).textContent;
  var btn = document.getElementById(btnId);
  var done = function() {{
    var orig = btn.getAttribute('data-orig') || btn.textContent;
    btn.setAttribute('data-orig', orig);
    btn.textContent = '已复制到剪贴板';
    btn.classList.add('copied');
    setTimeout(function() {{ btn.textContent = orig; btn.classList.remove('copied'); }}, 2000);
  }};
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(text).then(done).catch(function() {{ fallbackCopy(text, done); }});
  }} else {{
    fallbackCopy(text, done);
  }}
}}
function fallbackCopy(text, cb) {{
  var ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try {{ document.execCommand('copy'); cb(); }} catch (e) {{}}
  document.body.removeChild(ta);
}}
(function() {{
  var ua = navigator.userAgent || '';
  if (/MicroMessenger|QQ\\//i.test(ua)) {{
    document.getElementById('wx-notice').style.display = 'block';
  }}
  if (!/Windows/i.test(ua) && /Mac|Linux|X11/i.test(ua)) {{
    showTab('unix');
  }}
}})();
</script>
</body>
</html>
"""


def render_expired_html() -> str:
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>远程协助</title>
<style>
  body {
    margin: 0; padding: 32px 16px; background: #f4f7fb; color: #1b2430;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    display: flex; justify-content: center;
  }
  .card {
    max-width: 480px; width: 100%; background: #fff; border: 1px solid #dfe6f0;
    border-radius: 16px; padding: 28px 24px; text-align: center;
    box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
  }
  h1 { margin: 0 0 10px; font-size: 20px; color: #b91c1c; }
  p { margin: 0; color: #5c6878; font-size: 14px; line-height: 1.7; }
</style>
</head>
<body>
<div class="card">
  <h1>链接已失效</h1>
  <p>链接已失效，请联系对方重新发送。</p>
</div>
</body>
</html>
"""


def render_cmd_script(public_url: str, token: str) -> bytes:
    go_url = f"{public_url}/go/{token}"
    if is_private_or_local_url(public_url):
        # On LAN / Tailscale, bypass any local system proxy first so stale proxies never stall LAN fetches.
        ps_inline = (
            "[Net.ServicePointManager]::SecurityProtocol = "
            "[Net.SecurityProtocolType]::Tls12 -bor 3072; "
            f"$u = '{go_url}'; $s = $null; "
            "$origProxy = [System.Net.WebRequest]::DefaultWebProxy; "
            "[System.Net.WebRequest]::DefaultWebProxy = $null; "
            "try { $s = irm $u -ErrorAction Stop } "
            "catch { [System.Net.WebRequest]::DefaultWebProxy = $origProxy; "
            "try { $s = irm $u -ErrorAction Stop } catch { exit 1 } }; "
            "if (-not $s) { exit 1 }; iex $s"
        )
    else:
        ps_inline = (
            "[Net.ServicePointManager]::SecurityProtocol = "
            "[Net.SecurityProtocolType]::Tls12 -bor 3072; "
            f"$u = '{go_url}'; $s = $null; "
            "try { $s = irm $u -ErrorAction Stop } "
            "catch { [System.Net.WebRequest]::DefaultWebProxy = $null; "
            "try { $s = irm $u -ErrorAction Stop } catch { exit 1 } }; "
            "if (-not $s) { exit 1 }; iex $s"
        )
    lines = [
        "@echo off",
        "chcp 65001 >nul",
        "title 远程协助",
        "echo 正在连接远程协助，请稍候...",
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "{ps_inline}"',
        "if errorlevel 1 (",
        "  echo.",
        "  echo 连接失败：链接可能已过期或已被使用，请联系对方重新发送。",
        "  pause",
        ")",
        "",
    ]
    return "\r\n".join(lines).encode("utf-8")


class ScanRateLimiter:
    """Bounded per-IP sliding-window anti-scan limiter for public endpoints."""

    def __init__(
        self,
        limit: int = DEFAULT_SCAN_LIMIT,
        window_sec: float = DEFAULT_SCAN_WINDOW_SEC,
        ban_sec: float = DEFAULT_SCAN_BAN_SEC,
        max_tracked_ips: int = MAX_TRACKED_SCAN_IPS,
    ) -> None:
        self.limit = limit
        self.window_sec = window_sec
        self.ban_sec = ban_sec
        self.max_tracked_ips = max_tracked_ips
        self._hits: dict[str, deque[float]] = {}
        self._banned_until: dict[str, float] = {}

    def check_banned(self, ip: str, now_mono: float) -> int:
        deadline = self._banned_until.get(ip)
        if deadline is None:
            return 0
        remaining = deadline - now_mono
        if remaining > 0:
            return max(1, int(math.ceil(remaining)))
        self._banned_until.pop(ip, None)
        self._hits.pop(ip, None)
        return 0

    def record_strike(self, ip: str, now_mono: float) -> bool:
        """Record an invalid public request (403/410). Returns True if IP is now banned."""
        if self.check_banned(ip, now_mono) > 0:
            return True
        dq = self._hits.get(ip)
        if dq is None:
            dq = deque()
            self._hits[ip] = dq
        cutoff = now_mono - self.window_sec
        while dq and dq[0] <= cutoff:
            dq.popleft()
        dq.append(now_mono)
        banned_now = False
        if len(dq) >= self.limit:
            self._banned_until[ip] = now_mono + self.ban_sec
            self._hits.pop(ip, None)
            banned_now = True
            logger.warning(
                "Anti-scan ban triggered: ip=%s strikes=%d ban=%.0fs",
                ip,
                self.limit,
                self.ban_sec,
            )
        if (len(self._hits) + len(self._banned_until)) > self.max_tracked_ips:
            self._prune(now_mono)
        return banned_now

    def _prune(self, now_mono: float) -> None:
        # 1. Remove expired bans
        expired_bans = [
            ip for ip, until in self._banned_until.items() if until <= now_mono
        ]
        for ip in expired_bans:
            del self._banned_until[ip]

        # 2. Remove stale hit deques
        cutoff = now_mono - self.window_sec
        stale_hits = []
        for ip, dq in self._hits.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_hits.append(ip)
        for ip in stale_hits:
            del self._hits[ip]

        # 3. If still over cap, evict oldest entries
        excess = (len(self._hits) + len(self._banned_until)) - self.max_tracked_ips
        if excess > 0 and self._hits:
            oldest_hits = sorted(self._hits.items(), key=lambda kv: kv[1][-1])
            for ip, _ in oldest_hits[:excess]:
                self._hits.pop(ip, None)
        excess = (len(self._hits) + len(self._banned_until)) - self.max_tracked_ips
        if excess > 0 and self._banned_until:
            soonest_bans = sorted(self._banned_until.items(), key=lambda kv: kv[1])
            for ip, _ in soonest_bans[:excess]:
                self._banned_until.pop(ip, None)

    @property
    def tracked_count(self) -> int:
        return len(self._hits) + len(self._banned_until)


def extract_client_ip(
    headers: dict[str, str],
    writer: asyncio.StreamWriter,
    *,
    trust_proxy: bool = True,
) -> str:
    if trust_proxy:
        cf_ip = headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip[:64]
        xff = headers.get("x-forwarded-for", "").strip()
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                return first[:64]
    peer = writer.get_extra_info("peername")
    if isinstance(peer, (tuple, list)) and peer:
        return str(peer[0])[:64]
    return "unknown"


class WSProtocolError(Exception):
    def __init__(self, close_code: int, message: str) -> None:
        super().__init__(message)
        self.close_code = close_code


class HTTPRequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class InviteRecord:
    token: str
    ttl_sec: int
    created_at: str
    expires_at: str
    expires_mono: float
    used: bool = False
    used_at: str | None = None
    session_code: str | None = None

    def is_valid(self, now_mono: float) -> bool:
        return (not self.used) and (now_mono < self.expires_mono)

    def to_public_dict(self, public_url: str) -> dict[str, Any]:
        return {
            "invite_token": self.token,
            "ttl_sec": self.ttl_sec,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "used": self.used,
            "web_url": f"{public_url}/s/{self.token}",
            "dl_cmd_url": f"{public_url}/dl/{self.token}.cmd",
            "ps_cmd": build_ps_cmd(public_url, self.token),
            "sh_cmd": build_sh_cmd(public_url, self.token),
        }


@dataclass
class AgentSession:
    code: str
    lease_token: str
    hostname: str
    os_name: str
    arch: str
    user: str
    cwd: str
    connected_at: str
    last_seen: str
    writer: asyncio.StreamWriter
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pending: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    status: str = "online"  # "online" | "reconnecting"
    closed: bool = False
    revoked: bool = False
    conn_seq: int = 1
    grace_task: asyncio.Task[None] | None = None

    def to_public_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "hostname": self.hostname,
            "os": self.os_name,
            "arch": self.arch,
            "user": self.user,
            "cwd": self.cwd,
            "connected_at": self.connected_at,
            "last_seen": self.last_seen,
            "status": self.status,
        }

    async def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        frame = encode_ws_frame(opcode, payload, fin=True)
        async with self.write_lock:
            if self.closed or self.revoked or self.writer.is_closing():
                raise ConnectionError("WebSocket session is closed")
            self.writer.write(frame)
            await self.writer.drain()

    async def send_json(self, obj: dict[str, Any]) -> None:
        data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        await self.send_frame(OP_TEXT, data)

    async def send_close(self, code: int = 1000, reason: str = "") -> None:
        payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
        try:
            async with self.write_lock:
                if not self.writer.is_closing():
                    self.writer.write(encode_ws_frame(OP_CLOSE, payload, fin=True))
                    await self.writer.drain()
        except Exception:
            pass

    def cancel_grace_timer(self) -> None:
        if self.grace_task is not None:
            self.grace_task.cancel()
            self.grace_task = None

    def fail_all_pending(self, reason: str = "agent disconnected") -> None:
        self.closed = True
        pending_items = list(self.pending.items())
        self.pending.clear()
        for _, fut in pending_items:
            if not fut.done():
                fut.set_exception(ConnectionError(reason))


@dataclass(eq=False)
class AdminClient:
    client_id: str
    writer: asyncio.StreamWriter
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: bool = False

    async def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        frame = encode_ws_frame(opcode, payload, fin=True)
        async with self.write_lock:
            if self.closed or self.writer.is_closing():
                raise ConnectionError("Admin WebSocket is closed")
            self.writer.write(frame)
            await self.writer.drain()

    async def send_json(self, obj: dict[str, Any]) -> None:
        data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        await self.send_frame(OP_TEXT, data)

    async def send_close(self, code: int = 1000, reason: str = "") -> None:
        payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
        try:
            async with self.write_lock:
                if not self.writer.is_closing():
                    self.writer.write(encode_ws_frame(OP_CLOSE, payload, fin=True))
                    await self.writer.drain()
        except Exception:
            pass


class RelayServer:
    def __init__(self, config: RelayConfig) -> None:
        self.config = config
        self._admin_token_bytes = config.admin_token.encode("utf-8")
        self.sessions: dict[str, AgentSession] = {}
        self.sessions_by_lease: dict[str, AgentSession] = {}
        self.invites: dict[str, InviteRecord] = {}
        self.admin_clients: set[AdminClient] = set()
        self.active_agent_ws_count: int = 0
        self.scan_limiter = ScanRateLimiter(
            limit=config.scan_limit,
            window_sec=config.scan_window_sec,
            ban_sec=config.scan_ban_sec,
            max_tracked_ips=MAX_TRACKED_SCAN_IPS,
        )
        self._server: asyncio.AbstractServer | None = None
        self._ws_writers: set[asyncio.StreamWriter] = set()
        self._agent_ws_writers: set[asyncio.StreamWriter] = set()

    def _generate_unique_code(self, avoid: set[str] | None = None) -> str:
        excluded = set(self.sessions.keys())
        if avoid:
            excluded.update(avoid)
        for _ in range(1000):
            code = str(secrets.randbelow(900000) + 100000)
            if code not in excluded:
                return code
        raise RuntimeError("failed to allocate unique 6-digit pairing code")

    def _generate_unique_invite_token(self) -> str:
        for _ in range(100):
            tok = secrets.token_urlsafe(12)
            if tok not in self.invites:
                return tok
        raise RuntimeError("failed to allocate unique invite token")

    def _prune_invites(self, now_mono: float) -> None:
        # Remove used or expired invites that are no longer valid when store grows
        stale = [
            tok
            for tok, inv in self.invites.items()
            if inv.used or now_mono >= inv.expires_mono
        ]
        for tok in stale:
            del self.invites[tok]

    def _pending_invites(self, now_mono: float | None = None) -> list[InviteRecord]:
        if now_mono is None:
            now_mono = asyncio.get_running_loop().time()
        self._prune_invites(now_mono)
        return sorted(
            (inv for inv in self.invites.values() if inv.is_valid(now_mono)),
            key=lambda x: x.created_at,
        )

    def _pending_invite_count(self, now_mono: float | None = None) -> int:
        return len(self._pending_invites(now_mono))

    def _online_session_count(self) -> int:
        return sum(1 for s in self.sessions.values() if s.status == "online")

    def _sorted_public_sessions(self) -> list[dict[str, str]]:
        return [
            s.to_public_dict()
            for s in sorted(self.sessions.values(), key=lambda x: x.connected_at)
        ]

    def _check_bearer_auth(self, headers: dict[str, str]) -> bool:
        auth = headers.get("authorization", "")
        parts = auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        provided = parts[1].encode("utf-8")
        return hmac.compare_digest(provided, self._admin_token_bytes)

    def _broadcast_admin(self, event: dict[str, Any]) -> None:
        if not self.admin_clients:
            return
        payload = dict(event)
        payload.setdefault("server_time", utc_now_iso())
        for client in list(self.admin_clients):
            asyncio.create_task(self._deliver_admin_event(client, payload))

    async def _deliver_admin_event(
        self, client: AdminClient, payload: dict[str, Any]
    ) -> None:
        try:
            await asyncio.wait_for(client.send_json(payload), timeout=5.0)
        except Exception:
            client.closed = True
            self.admin_clients.discard(client)
            try:
                client.writer.close()
            except Exception:
                pass

    def _remove_session_permanent(
        self, session: AgentSession, reason: str
    ) -> bool:
        if session.revoked and session.code not in self.sessions:
            return False
        session.revoked = True
        session.cancel_grace_timer()
        removed = False
        if self.sessions.get(session.code) is session:
            del self.sessions[session.code]
            removed = True
        if self.sessions_by_lease.get(session.lease_token) is session:
            del self.sessions_by_lease[session.lease_token]
            removed = True
        session.fail_all_pending(reason)
        if removed:
            reason_zh = DISCONNECT_REASON_ZH.get(reason, reason)
            logger.info(
                "Agent session destroyed: code=%s reason=%s online=%d total=%d",
                session.code,
                reason,
                self._online_session_count(),
                len(self.sessions),
            )
            self._broadcast_admin(
                {
                    "type": "agent_disconnected",
                    "session": session.to_public_dict(),
                    "code": session.code,
                    "hostname": session.hostname,
                    "os": session.os_name,
                    "arch": session.arch,
                    "user": session.user,
                    "reason": reason,
                    "reason_zh": reason_zh,
                    "pending_invites": self._pending_invite_count(),
                }
            )
        return removed

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.host,
            port=self.config.port,
            limit=MAX_HTTP_HEADER_BYTES,
            reuse_address=True,
        )
        sockets = self._server.sockets or []
        addrs = ", ".join(str(sock.getsockname()) for sock in sockets)
        logger.info(
            "Relay server v%s listening on %s (single-session, public_url=%s, trust_proxy=%s, grace=%.0fs, scan_limit=%d/%.0fs ban=%.0fs)",
            SERVER_VERSION,
            addrs,
            self.config.public_url or f"dynamic({self.config.effective_public_url})",
            self.config.trust_proxy_enabled,
            self.config.lease_grace_sec,
            self.config.scan_limit,
            self.config.scan_window_sec,
            self.config.scan_ban_sec,
        )

    @property
    def bound_port(self) -> int:
        if not self._server or not self._server.sockets:
            return self.config.port
        return int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        logger.info("Shutting down relay server...")
        if self._server is not None:
            self._server.close()

        for session in list(self.sessions.values()):
            session.cancel_grace_timer()
            session.revoked = True
            await session.send_close(1001, "server shutting down")
            session.fail_all_pending("server shutting down")
        self.sessions.clear()
        self.sessions_by_lease.clear()

        for admin in list(self.admin_clients):
            admin.closed = True
            await admin.send_close(1001, "server shutting down")
        self.admin_clients.clear()

        for writer in list(self._ws_writers):
            try:
                writer.close()
            except Exception:
                pass

        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=5.0)
            except asyncio.TimeoutError:
                pass
            self._server = None
        logger.info("Relay server stopped.")

    async def _send_raw_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        reason = HTTP_REASON_PHRASES.get(status, "OK")
        lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        raw_headers = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        writer.write(raw_headers)
        if not head_only and body:
            writer.write(body)
        await writer.drain()

    async def _send_json_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        await self._send_raw_response(
            writer,
            status,
            "application/json; charset=utf-8",
            body,
            extra_headers=extra_headers,
            head_only=head_only,
        )

    async def _read_http_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> tuple[str, str, str, dict[str, str], bytes]:
        try:
            header_blob = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=HTTP_READ_TIMEOUT_SEC
            )
        except asyncio.TimeoutError as exc:
            raise HTTPRequestError(408, "request timeout") from exc
        except asyncio.LimitOverrunError as exc:
            raise HTTPRequestError(413, "headers too large") from exc
        except asyncio.IncompleteReadError as exc:
            if not exc.partial:
                raise EOFError("empty connection") from exc
            raise HTTPRequestError(400, "malformed HTTP request") from exc

        try:
            header_text = header_blob[:-4].decode("iso-8859-1")
        except UnicodeDecodeError as exc:
            raise HTTPRequestError(400, "invalid header encoding") from exc

        lines = header_text.split("\r\n")
        if not lines or not lines[0]:
            raise HTTPRequestError(400, "empty request line")

        req_parts = lines[0].split(" ")
        if len(req_parts) != 3:
            raise HTTPRequestError(400, "invalid request line")

        method, raw_target, http_version = req_parts
        if not http_version.startswith("HTTP/1."):
            raise HTTPRequestError(400, "unsupported HTTP version")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                raise HTTPRequestError(400, "malformed header line")
            k, v = line.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            if key in headers:
                headers[key] = f"{headers[key]}, {val}"
            else:
                headers[key] = val

        parsed = urlsplit(raw_target)
        path = parsed.path or "/"
        query = parsed.query
        body = b""

        expect_100 = headers.get("expect", "").lower() == "100-continue"

        transfer_encoding = headers.get("transfer-encoding", "").lower()
        if "chunked" in transfer_encoding:
            if expect_100:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await writer.drain()
            body = await self._read_chunked_body(reader)
        elif "content-length" in headers:
            try:
                content_length = int(headers["content-length"])
            except ValueError as exc:
                raise HTTPRequestError(400, "invalid Content-Length") from exc
            if content_length < 0:
                raise HTTPRequestError(400, "negative Content-Length")
            if content_length > MAX_HTTP_BODY_BYTES:
                raise HTTPRequestError(413, "payload too large")
            if content_length > 0:
                if expect_100:
                    writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                    await writer.drain()
                try:
                    body = await asyncio.wait_for(
                        read_exact(reader, content_length),
                        timeout=HTTP_READ_TIMEOUT_SEC,
                    )
                except asyncio.TimeoutError as exc:
                    raise HTTPRequestError(408, "body read timeout") from exc
                except asyncio.IncompleteReadError as exc:
                    raise HTTPRequestError(400, "incomplete request body") from exc

        return method.upper(), path, query, headers, body

    async def _read_chunked_body(self, reader: asyncio.StreamReader) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                size_line = await asyncio.wait_for(
                    reader.readuntil(b"\r\n"), timeout=HTTP_READ_TIMEOUT_SEC
                )
            except asyncio.TimeoutError as exc:
                raise HTTPRequestError(408, "chunked body timeout") from exc
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
                raise HTTPRequestError(400, "malformed chunked body") from exc

            size_token = size_line[:-2].split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_token, 16)
            except ValueError as exc:
                raise HTTPRequestError(400, "invalid chunk size") from exc

            if chunk_size < 0:
                raise HTTPRequestError(400, "negative chunk size")
            if chunk_size == 0:
                while True:
                    trailer = await asyncio.wait_for(
                        reader.readuntil(b"\r\n"), timeout=HTTP_READ_TIMEOUT_SEC
                    )
                    if trailer == b"\r\n":
                        break
                break

            total += chunk_size
            if total > MAX_HTTP_BODY_BYTES:
                raise HTTPRequestError(413, "payload too large")

            try:
                chunk_data = await asyncio.wait_for(
                    read_exact(reader, chunk_size), timeout=HTTP_READ_TIMEOUT_SEC
                )
                crlf = await asyncio.wait_for(
                    read_exact(reader, 2), timeout=HTTP_READ_TIMEOUT_SEC
                )
            except asyncio.TimeoutError as exc:
                raise HTTPRequestError(408, "chunked body timeout") from exc
            except asyncio.IncompleteReadError as exc:
                raise HTTPRequestError(400, "incomplete chunk") from exc

            if crlf != b"\r\n":
                raise HTTPRequestError(400, "missing chunk CRLF")
            chunks.append(chunk_data)

        return b"".join(chunks)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        upgraded = False
        try:
            method, path, query, headers, body = await self._read_http_request(
                reader, writer
            )

            # Public health endpoint
            if path == "/health":
                if method in ("GET", "HEAD"):
                    await self._send_json_response(
                        writer,
                        200,
                        {"ok": True, "active_sessions": self._online_session_count()},
                        head_only=(method == "HEAD"),
                    )
                else:
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                return

            # WebSocket endpoints
            if path == "/ws/agent":
                if method != "GET":
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                client_ip = extract_client_ip(
                    headers, writer, trust_proxy=self.config.trust_proxy_enabled
                )
                upgraded = await self._handle_agent_ws_upgrade(
                    reader, writer, headers, query, client_ip
                )
                return

            if path == "/ws/admin":
                if not self._check_bearer_auth(headers):
                    await self._send_json_response(
                        writer,
                        401,
                        {"ok": False, "error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return
                if method != "GET":
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                upgraded = await self._handle_admin_ws_upgrade(
                    reader, writer, headers
                )
                return

            # Public onboarding endpoints (preview-safe: NEVER consume invite!)
            if (
                path.startswith("/s/")
                or path.startswith("/dl/")
                or path.startswith("/go/")
                or path.startswith("/sh/")
            ):
                if method not in ("GET", "HEAD"):
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                client_ip = extract_client_ip(
                    headers, writer, trust_proxy=self.config.trust_proxy_enabled
                )
                req_public_url = self.config.resolve_public_url_for_request(headers)
                await self._handle_onboarding(
                    writer,
                    path,
                    client_ip=client_ip,
                    head_only=(method == "HEAD"),
                    public_url=req_public_url,
                )
                return

            # Admin API endpoints (Bearer auth required)
            if path == "/api/info":
                if not self._check_bearer_auth(headers):
                    await self._send_json_response(
                        writer,
                        401,
                        {"ok": False, "error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return
                if method != "GET":
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                req_public_url = self.config.resolve_public_url_for_request(headers)
                now_mono = asyncio.get_running_loop().time()
                await self._send_json_response(
                    writer,
                    200,
                    {
                        "ok": True,
                        "version": SERVER_VERSION,
                        "public_url": req_public_url,
                        "ws_agent_url": to_ws_agent_url(req_public_url),
                        "invite_ttl_sec": self.config.invite_ttl_sec,
                        "active_sessions": self._online_session_count(),
                        "pending_invites": self._pending_invite_count(now_mono),
                        "trust_proxy": self.config.trust_proxy_enabled,
                    },
                )
                return

            if path == "/api/invites" or path.startswith("/api/invites/"):
                if not self._check_bearer_auth(headers):
                    await self._send_json_response(
                        writer,
                        401,
                        {"ok": False, "error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return
                req_public_url = self.config.resolve_public_url_for_request(headers)
                await self._handle_invites_api(
                    writer, method, path, body, public_url=req_public_url
                )
                return

            if path == "/api/sessions":
                if not self._check_bearer_auth(headers):
                    await self._send_json_response(
                        writer,
                        401,
                        {"ok": False, "error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return
                if method != "GET":
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                await self._send_json_response(
                    writer, 200, {"sessions": self._sorted_public_sessions()}
                )
                return

            if path.startswith("/api/sessions/"):
                if not self._check_bearer_auth(headers):
                    await self._send_json_response(
                        writer,
                        401,
                        {"ok": False, "error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return
                if method != "DELETE":
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                code = path[len("/api/sessions/") :].strip("/")
                await self._handle_delete_session(writer, code)
                return

            if path == "/api/invoke":
                if not self._check_bearer_auth(headers):
                    await self._send_json_response(
                        writer,
                        401,
                        {"ok": False, "error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return
                if method != "POST":
                    await self._send_json_response(
                        writer, 405, {"ok": False, "error": "method not allowed"}
                    )
                    return
                await self._handle_invoke(writer, body)
                return

            await self._send_json_response(
                writer, 404, {"ok": False, "error": "not found"}
            )
        except EOFError:
            pass
        except HTTPRequestError as exc:
            try:
                await self._send_json_response(
                    writer, exc.status, {"ok": False, "error": exc.message}
                )
            except Exception:
                pass
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass
        except Exception:
            logger.exception("Unhandled error in client connection")
            if not upgraded:
                try:
                    await self._send_json_response(
                        writer, 500, {"ok": False, "error": "internal server error"}
                    )
                except Exception:
                    pass
        finally:
            if not upgraded:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _handle_invites_api(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        body: bytes,
        *,
        public_url: str | None = None,
    ) -> None:
        loop = asyncio.get_running_loop()
        now_mono = loop.time()
        pub = (public_url or self.config.effective_public_url).rstrip("/")

        if path == "/api/invites":
            if method == "GET":
                active = [
                    inv.to_public_dict(pub)
                    for inv in self._pending_invites(now_mono)
                ]
                await self._send_json_response(
                    writer,
                    200,
                    {"ok": True, "invites": active, "pending_invites": len(active)},
                )
                return

            if method == "POST":
                ttl_sec = self.config.invite_ttl_sec
                if body.strip():
                    try:
                        payload = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        await self._send_json_response(
                            writer, 400, {"ok": False, "error": "invalid JSON body"}
                        )
                        return
                    if not isinstance(payload, dict):
                        await self._send_json_response(
                            writer,
                            400,
                            {"ok": False, "error": "JSON body must be an object"},
                        )
                        return
                    try:
                        ttl_sec = parse_invite_ttl(
                            payload.get("ttl_sec"), self.config.invite_ttl_sec
                        )
                    except ValueError as exc:
                        await self._send_json_response(
                            writer, 400, {"ok": False, "error": str(exc)}
                        )
                        return

                self._prune_invites(now_mono)
                if len(self.invites) >= MAX_STORED_INVITES:
                    await self._send_json_response(
                        writer,
                        503,
                        {"ok": False, "error": "too many active invites"},
                    )
                    return

                token = self._generate_unique_invite_token()
                now_dt = utc_now()
                exp_dt = now_dt + timedelta(seconds=ttl_sec)
                record = InviteRecord(
                    token=token,
                    ttl_sec=ttl_sec,
                    created_at=format_iso_utc(now_dt),
                    expires_at=format_iso_utc(exp_dt),
                    expires_mono=now_mono + ttl_sec,
                )
                self.invites[token] = record

                web_url = f"{pub}/s/{token}"
                dl_cmd_url = f"{pub}/dl/{token}.cmd"
                ps_cmd = build_ps_cmd(pub, token)
                sh_cmd = build_sh_cmd(pub, token)
                share_text = build_share_text(web_url, ps_cmd, ttl_sec)

                pending_count = self._pending_invite_count(now_mono)
                logger.info(
                    "Invite created: ttl=%ds pending=%d", ttl_sec, pending_count
                )
                self._broadcast_admin(
                    {
                        "type": "invite_created",
                        "invite_token": token,
                        "ttl_sec": ttl_sec,
                        "expires_at": record.expires_at,
                        "pending_invites": pending_count,
                    }
                )
                await self._send_json_response(
                    writer,
                    200,
                    {
                        "ok": True,
                        "invite_token": token,
                        "ttl_sec": ttl_sec,
                        "expires_at": record.expires_at,
                        "web_url": web_url,
                        "dl_cmd_url": dl_cmd_url,
                        "ps_cmd": ps_cmd,
                        "sh_cmd": sh_cmd,
                        "share_text": share_text,
                    },
                )
                return

            await self._send_json_response(
                writer, 405, {"ok": False, "error": "method not allowed"}
            )
            return

        # DELETE /api/invites/{token}
        if method != "DELETE":
            await self._send_json_response(
                writer, 405, {"ok": False, "error": "method not allowed"}
            )
            return

        token = path[len("/api/invites/") :]
        if not INVITE_TOKEN_RE.match(token):
            await self._send_json_response(
                writer, 404, {"ok": False, "error": "invite not found"}
            )
            return

        self._prune_invites(now_mono)
        inv = self.invites.pop(token, None)
        if inv is None or not inv.is_valid(now_mono):
            await self._send_json_response(
                writer, 404, {"ok": False, "error": "invite not found"}
            )
            return

        inv.used = True
        pending_count = self._pending_invite_count(now_mono)
        logger.info("Invite revoked: pending=%d", pending_count)
        self._broadcast_admin(
            {
                "type": "invite_revoked",
                "invite_token": token,
                "pending_invites": pending_count,
            }
        )
        await self._send_json_response(
            writer,
            200,
            {
                "ok": True,
                "revoked": True,
                "invite_token": token,
                "pending_invites": pending_count,
            },
        )

    def _lookup_valid_invite_readonly(self, token: str) -> InviteRecord | None:
        if not INVITE_TOKEN_RE.match(token):
            return None
        inv = self.invites.get(token)
        if inv is None:
            return None
        now_mono = asyncio.get_running_loop().time()
        if not inv.is_valid(now_mono):
            return None
        return inv

    def _load_template(
        self, filename: str, token: str, *, public_url: str | None = None
    ) -> bytes | None:
        tpl_path = Path(self.config.template_dir) / filename
        if not tpl_path.is_file():
            logger.error("Template file missing: %s", tpl_path)
            return None
        # utf-8-sig strips any UTF-8 BOM on disk so PS 5.1 `irm ... | iex` never chokes on \uFEFF
        text = tpl_path.read_text(encoding="utf-8-sig")
        ws_url = to_ws_agent_url(public_url or self.config.effective_public_url)
        rendered = text.replace("__INVITE_TOKEN__", token).replace(
            "__RELAY_WS_URL__", ws_url
        )
        return rendered.encode("utf-8")

    async def _send_rate_limited(
        self,
        writer: asyncio.StreamWriter,
        retry_after: int,
        head_only: bool = False,
    ) -> None:
        await self._send_json_response(
            writer,
            429,
            {
                "ok": False,
                "error": "too many requests",
                "retry_after": retry_after,
            },
            extra_headers={"Retry-After": str(retry_after)},
            head_only=head_only,
        )

    async def _handle_onboarding(
        self,
        writer: asyncio.StreamWriter,
        path: str,
        *,
        client_ip: str = "unknown",
        head_only: bool = False,
        public_url: str | None = None,
    ) -> None:
        now_mono = asyncio.get_running_loop().time()
        pub = (public_url or self.config.effective_public_url).rstrip("/")
        retry_after = self.scan_limiter.check_banned(client_ip, now_mono)
        if retry_after > 0:
            await self._send_rate_limited(writer, retry_after, head_only=head_only)
            return

        sec_headers = {
            "X-Robots-Tag": "noindex, nofollow",
            "X-Content-Type-Options": "nosniff",
        }

        if path.startswith("/s/"):
            token = path[len("/s/") :]
            inv = self._lookup_valid_invite_readonly(token)
            if inv is None:
                self.scan_limiter.record_strike(client_ip, now_mono)
                await self._send_raw_response(
                    writer,
                    410,
                    "text/html; charset=utf-8",
                    render_expired_html().encode("utf-8"),
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            html_bytes = render_onboarding_html(
                pub, token, inv.ttl_sec
            ).encode("utf-8")
            await self._send_raw_response(
                writer,
                200,
                "text/html; charset=utf-8",
                html_bytes,
                extra_headers=sec_headers,
                head_only=head_only,
            )
            return

        if path.startswith("/dl/"):
            rest = path[len("/dl/") :]
            if not rest.endswith(".cmd"):
                await self._send_raw_response(
                    writer,
                    404,
                    "text/plain; charset=utf-8",
                    b"Not Found\n",
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            token = rest[: -len(".cmd")]
            inv = self._lookup_valid_invite_readonly(token)
            if inv is None:
                self.scan_limiter.record_strike(client_ip, now_mono)
                await self._send_raw_response(
                    writer,
                    410,
                    "text/plain; charset=utf-8",
                    "链接已失效，请联系对方重新发送。\r\n".encode(
                        "utf-8"
                    ),
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            cmd_bytes = render_cmd_script(pub, token)
            dl_headers = {
                **sec_headers,
                "Content-Disposition": 'attachment; filename="remote-assist.cmd"',
            }
            await self._send_raw_response(
                writer,
                200,
                "application/octet-stream",
                cmd_bytes,
                extra_headers=dl_headers,
                head_only=head_only,
            )
            return

        if path.startswith("/go/"):
            token = path[len("/go/") :]
            inv = self._lookup_valid_invite_readonly(token)
            if inv is None:
                self.scan_limiter.record_strike(client_ip, now_mono)
                msg = (
                    'Write-Host "链接已失效，请联系对方重新发送。" '
                    "-ForegroundColor Red\nexit 1\n"
                ).encode("utf-8")
                await self._send_raw_response(
                    writer,
                    410,
                    "text/plain; charset=utf-8",
                    msg,
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            script_bytes = self._load_template("helper.ps1", token, public_url=pub)
            if script_bytes is None:
                await self._send_raw_response(
                    writer,
                    503,
                    "text/plain; charset=utf-8",
                    b"helper.ps1 template unavailable\n",
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            await self._send_raw_response(
                writer,
                200,
                "text/plain; charset=utf-8",
                script_bytes,
                extra_headers=sec_headers,
                head_only=head_only,
            )
            return

        if path.startswith("/sh/"):
            token = path[len("/sh/") :]
            inv = self._lookup_valid_invite_readonly(token)
            if inv is None:
                self.scan_limiter.record_strike(client_ip, now_mono)
                msg = (
                    'import sys; print("链接已失效，请联系对方重新发送。"); '
                    "sys.exit(1)\n"
                ).encode("utf-8")
                await self._send_raw_response(
                    writer,
                    410,
                    "text/plain; charset=utf-8",
                    msg,
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            script_bytes = self._load_template("helper.py", token, public_url=pub)
            if script_bytes is None:
                await self._send_raw_response(
                    writer,
                    503,
                    "text/plain; charset=utf-8",
                    b"helper.py template unavailable\n",
                    extra_headers=sec_headers,
                    head_only=head_only,
                )
                return
            await self._send_raw_response(
                writer,
                200,
                "text/plain; charset=utf-8",
                script_bytes,
                extra_headers=sec_headers,
                head_only=head_only,
            )
            return

        await self._send_json_response(
            writer, 404, {"ok": False, "error": "not found"}
        )

    async def _handle_delete_session(
        self, writer: asyncio.StreamWriter, code: str
    ) -> None:
        if not code:
            await self._send_json_response(
                writer, 404, {"ok": False, "error": "session not found"}
            )
            return
        session = self.sessions.get(code)
        if session is None or session.revoked:
            await self._send_json_response(
                writer, 404, {"ok": False, "error": "session not found"}
            )
            return

        old_writer = session.writer
        try:
            await asyncio.wait_for(
                session.send_json({"type": "kick", "reason": "engineer_closed"}),
                timeout=3.0,
            )
            await asyncio.wait_for(
                session.send_close(1000, "engineer_closed"), timeout=2.0
            )
        except Exception:
            pass

        self._remove_session_permanent(session, "admin_kicked")
        try:
            old_writer.close()
        except Exception:
            pass

        await self._send_json_response(
            writer,
            200,
            {"ok": True, "code": code, "disconnected": True},
        )

    async def _handle_invoke(
        self, writer: asyncio.StreamWriter, body: bytes
    ) -> None:
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            await self._send_json_response(
                writer, 400, {"ok": False, "error": "invalid JSON body"}
            )
            return

        if not isinstance(payload, dict):
            await self._send_json_response(
                writer, 400, {"ok": False, "error": "JSON body must be an object"}
            )
            return

        code = payload.get("code")
        tool = payload.get("tool")
        args = payload.get("args", {})

        if not isinstance(code, str) or not code.strip():
            await self._send_json_response(
                writer, 400, {"ok": False, "error": "code must be a non-empty string"}
            )
            return
        code = code.strip()

        if not isinstance(tool, str) or tool not in ALLOWED_TOOLS:
            await self._send_json_response(
                writer,
                400,
                {"ok": False, "error": f"unsupported tool: {tool!r}"},
            )
            return

        if args is None:
            args = {}
        if not isinstance(args, dict):
            await self._send_json_response(
                writer, 400, {"ok": False, "error": "args must be a JSON object"}
            )
            return

        try:
            timeout_sec = clamp_timeout(payload.get("timeout_sec"))
        except ValueError as exc:
            await self._send_json_response(
                writer, 400, {"ok": False, "error": str(exc)}
            )
            return

        session = self.sessions.get(code)
        if session is None or session.revoked:
            await self._send_json_response(
                writer, 404, {"ok": False, "error": "session not found"}
            )
            return
        if session.status != "online" or session.closed:
            await self._send_json_response(
                writer,
                503,
                {"ok": False, "error": "agent is reconnecting, please retry"},
            )
            return

        task_id = str(uuid.uuid4())
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        session.pending[task_id] = fut

        task_msg = {
            "type": "task",
            "id": task_id,
            "tool": tool,
            "args": args,
        }

        started = loop.time()
        self._broadcast_admin(
            {
                "type": "task_started",
                "id": task_id,
                "code": code,
                "tool": tool,
            }
        )

        try:
            await session.send_json(task_msg)
        except Exception:
            session.pending.pop(task_id, None)
            if not fut.done():
                fut.cancel()
            elif not fut.cancelled():
                fut.exception()
            try:
                session.writer.close()
            except Exception:
                pass
            self._broadcast_admin(
                {
                    "type": "task_finished",
                    "id": task_id,
                    "code": code,
                    "tool": tool,
                    "ok": False,
                    "elapsed_ms": int((loop.time() - started) * 1000),
                }
            )
            await self._send_json_response(
                writer, 502, {"ok": False, "error": "agent disconnected"}
            )
            return

        try:
            result_msg = await asyncio.wait_for(fut, timeout=timeout_sec)
        except asyncio.TimeoutError:
            elapsed = loop.time() - started
            logger.warning(
                "Task timeout: code=%s tool=%s id=%s elapsed=%.2fs",
                code,
                tool,
                task_id,
                elapsed,
            )
            self._broadcast_admin(
                {
                    "type": "task_finished",
                    "id": task_id,
                    "code": code,
                    "tool": tool,
                    "ok": False,
                    "elapsed_ms": int(elapsed * 1000),
                }
            )
            await self._send_json_response(
                writer, 504, {"ok": False, "error": "task timed out"}
            )
            return
        except ConnectionError:
            elapsed = loop.time() - started
            self._broadcast_admin(
                {
                    "type": "task_finished",
                    "id": task_id,
                    "code": code,
                    "tool": tool,
                    "ok": False,
                    "elapsed_ms": int(elapsed * 1000),
                }
            )
            await self._send_json_response(
                writer, 502, {"ok": False, "error": "agent disconnected"}
            )
            return
        finally:
            session.pending.pop(task_id, None)

        elapsed = loop.time() - started
        ok = bool(result_msg.get("ok"))
        self._broadcast_admin(
            {
                "type": "task_finished",
                "id": task_id,
                "code": code,
                "tool": tool,
                "ok": ok,
                "elapsed_ms": int(elapsed * 1000),
            }
        )
        if ok:
            data = result_msg.get("data")
            if data is None:
                data = {}
            logger.info(
                "Invoke ok: code=%s tool=%s id=%s elapsed=%.2fs",
                code,
                tool,
                task_id,
                elapsed,
            )
            await self._send_json_response(writer, 200, {"ok": True, "data": data})
        else:
            err_text = str(result_msg.get("error") or "task failed")
            logger.info(
                "Invoke error: code=%s tool=%s id=%s elapsed=%.2fs",
                code,
                tool,
                task_id,
                elapsed,
            )
            await self._send_json_response(
                writer, 200, {"ok": False, "error": err_text}
            )

    async def _validate_ws_upgrade_headers(
        self, writer: asyncio.StreamWriter, headers: dict[str, str]
    ) -> str | None:
        upgrade_tokens = [
            t.strip().lower() for t in headers.get("upgrade", "").split(",")
        ]
        conn_tokens = [
            t.strip().lower() for t in headers.get("connection", "").split(",")
        ]
        ws_key = headers.get("sec-websocket-key", "").strip()
        ws_version = headers.get("sec-websocket-version", "").strip()

        if (
            "websocket" not in upgrade_tokens
            or "upgrade" not in conn_tokens
            or not ws_key
        ):
            await self._send_json_response(
                writer, 400, {"ok": False, "error": "invalid WebSocket upgrade headers"}
            )
            return None

        if ws_version != "13":
            await self._send_json_response(
                writer,
                426,
                {"ok": False, "error": "unsupported WebSocket version"},
                extra_headers={"Sec-WebSocket-Version": "13"},
            )
            return None

        try:
            return compute_ws_accept(ws_key)
        except UnicodeEncodeError:
            await self._send_json_response(
                writer, 400, {"ok": False, "error": "invalid Sec-WebSocket-Key"}
            )
            return None

    async def _send_ws_101(
        self, writer: asyncio.StreamWriter, accept_key: str
    ) -> None:
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_key}\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(response)
        await writer.drain()

    async def _send_kick_and_close_writer(
        self,
        old_session: AgentSession,
        old_writer: asyncio.StreamWriter,
        kick_reason: str,
    ) -> None:
        kick_payload = json.dumps(
            {"type": "kick", "reason": kick_reason},
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        close_payload = struct.pack("!H", 1000) + kick_reason.encode("utf-8")[:123]
        try:
            async def _write_kick() -> None:
                async with old_session.write_lock:
                    if not old_writer.is_closing():
                        old_writer.write(encode_ws_frame(OP_TEXT, kick_payload, fin=True))
                        old_writer.write(encode_ws_frame(OP_CLOSE, close_payload, fin=True))
                        await old_writer.drain()

            await asyncio.wait_for(_write_kick(), timeout=1.5)
        except Exception:
            pass
        finally:
            try:
                old_writer.close()
            except Exception:
                pass

    async def _handle_agent_ws_upgrade(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        query: str,
        client_ip: str = "unknown",
    ) -> bool:
        loop = asyncio.get_running_loop()
        now_mono = loop.time()

        retry_after = self.scan_limiter.check_banned(client_ip, now_mono)
        if retry_after > 0:
            await self._send_rate_limited(writer, retry_after)
            return False

        qs = parse_qs(query, keep_blank_values=False)
        invite_tok = qs.get("invite", [None])[0]
        lease_tok = qs.get("lease", [None])[0]

        # Strict auth: must supply exactly one of ?invite= or ?lease=
        if bool(invite_tok) == bool(lease_tok):
            self.scan_limiter.record_strike(client_ip, now_mono)
            await self._send_json_response(
                writer,
                403,
                {"ok": False, "error": "forbidden: invite or lease token required"},
            )
            return False

        # Validate WebSocket headers BEFORE mutating/consuming any invite!
        accept_key = await self._validate_ws_upgrade_headers(writer, headers)
        if accept_key is None:
            return False

        resumed_session: AgentSession | None = None
        preallocated_code: str | None = None
        preallocated_lease: str | None = None
        kicked_sessions: list[tuple[AgentSession, asyncio.StreamWriter]] = []
        dangling_agent_writers: list[asyncio.StreamWriter] = []

        if invite_tok is not None:
            # First-time onboarding via one-time invite
            inv = (
                self.invites.get(invite_tok)
                if INVITE_TOKEN_RE.match(invite_tok)
                else None
            )
            if inv is None or not inv.is_valid(now_mono):
                self.scan_limiter.record_strike(client_ip, now_mono)
                await self._send_json_response(
                    writer,
                    403,
                    {"ok": False, "error": "invalid, used, or expired invite token"},
                )
                return False

            # Atomically consume invite token & enforce strict single-session mode
            # (zero awaits between check, consume, revoking other invites, and evicting prior sessions!)
            inv.used = True
            inv.used_at = utc_now_iso()
            self.invites.pop(invite_tok, None)

            # Revoke ALL other unused pending invites so pending_invites == 0
            for other_inv in list(self.invites.values()):
                other_inv.used = True
            self.invites.clear()

            # Evict ALL existing active/reconnecting sessions synchronously
            prior_sessions = list(self.sessions.values())
            avoid_codes = {s.code for s in prior_sessions}
            for old_sess in prior_sessions:
                old_w = old_sess.writer
                self._remove_session_permanent(old_sess, "replaced_by_new_session")
                kicked_sessions.append((old_sess, old_w))

            # Also close any unregistered prior agent WS connections
            kicked_writer_set = {w for _, w in kicked_sessions}
            for prior_w in list(self._agent_ws_writers):
                if prior_w is not writer and prior_w not in kicked_writer_set:
                    dangling_agent_writers.append(prior_w)

            preallocated_code = self._generate_unique_code(avoid=avoid_codes)
            preallocated_lease = secrets.token_hex(32)
            inv.session_code = preallocated_code
        else:
            # Reconnect via unlimited lease_token (NEVER check invite TTL, NEVER kick!)
            assert lease_tok is not None
            candidate = self.sessions_by_lease.get(lease_tok)
            if (
                candidate is None
                or candidate.revoked
                or not hmac.compare_digest(
                    candidate.lease_token.encode("ascii"),
                    lease_tok.encode("ascii", errors="ignore"),
                )
            ):
                self.scan_limiter.record_strike(client_ip, now_mono)
                await self._send_json_response(
                    writer,
                    403,
                    {"ok": False, "error": "invalid or revoked lease token"},
                )
                return False
            resumed_session = candidate

        # Deliver kick frames to replaced sessions promptly before completing new upgrade
        if kicked_sessions:
            await asyncio.gather(
                *(
                    self._send_kick_and_close_writer(
                        old_sess, old_w, "replaced_by_new_session"
                    )
                    for old_sess, old_w in kicked_sessions
                ),
                return_exceptions=True,
            )
        for prior_w in dangling_agent_writers:
            try:
                prior_w.close()
            except Exception:
                pass

        await self._send_ws_101(writer, accept_key)

        self.active_agent_ws_count += 1
        self._ws_writers.add(writer)
        self._agent_ws_writers.add(writer)
        try:
            await self._run_agent_ws_session(
                reader,
                writer,
                preallocated_code=preallocated_code,
                preallocated_lease=preallocated_lease,
                resumed_session=resumed_session,
            )
        finally:
            self.active_agent_ws_count = max(0, self.active_agent_ws_count - 1)
            self._ws_writers.discard(writer)
            self._agent_ws_writers.discard(writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        return True

    async def _handle_admin_ws_upgrade(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
    ) -> bool:
        if len(self.admin_clients) >= MAX_ADMIN_WS_CLIENTS:
            await self._send_json_response(
                writer, 503, {"ok": False, "error": "max admin clients reached"}
            )
            return False

        accept_key = await self._validate_ws_upgrade_headers(writer, headers)
        if accept_key is None:
            return False

        await self._send_ws_101(writer, accept_key)

        client = AdminClient(client_id=str(uuid.uuid4())[:8], writer=writer)
        self.admin_clients.add(client)
        self._ws_writers.add(writer)
        logger.info(
            "Admin WS connected: id=%s total_admins=%d",
            client.client_id,
            len(self.admin_clients),
        )
        try:
            await self._run_admin_ws_session(reader, client)
        finally:
            client.closed = True
            self.admin_clients.discard(client)
            self._ws_writers.discard(writer)
            logger.info(
                "Admin WS disconnected: id=%s total_admins=%d",
                client.client_id,
                len(self.admin_clients),
            )
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        return True

    async def _read_ws_frame(
        self, reader: asyncio.StreamReader
    ) -> tuple[bool, int, bytes] | None:
        try:
            hdr = await read_exact(reader, 2)
        except asyncio.IncompleteReadError as exc:
            if not exc.partial:
                return None
            raise ConnectionError("truncated WebSocket frame header") from exc

        b1, b2 = hdr[0], hdr[1]
        fin = (b1 & 0x80) != 0
        rsv = b1 & 0x70
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F

        if rsv != 0:
            raise WSProtocolError(1002, "non-zero RSV bits without extensions")
        if not masked:
            raise WSProtocolError(1002, "client frames must be masked")

        is_control = opcode >= 0x8
        if is_control:
            if not fin:
                raise WSProtocolError(1002, "control frames must not be fragmented")
            if length > 125:
                raise WSProtocolError(1002, "control frame payload > 125 bytes")

        if length == 126:
            length = struct.unpack("!H", await read_exact(reader, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await read_exact(reader, 8))[0]
            if length & (1 << 63):
                raise WSProtocolError(1002, "invalid 64-bit payload length MSB")

        if length > MAX_WS_FRAME_BYTES:
            raise WSProtocolError(
                1009, f"frame payload {length} exceeds 2MB limit"
            )

        mask_key = await read_exact(reader, 4)
        payload = await read_exact(reader, length) if length > 0 else b""
        unmasked = unmask_payload(payload, mask_key)
        return fin, opcode, unmasked

    async def _run_agent_ws_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        preallocated_code: str | None,
        preallocated_lease: str | None,
        resumed_session: AgentSession | None,
    ) -> None:
        loop = asyncio.get_running_loop()
        connected_mono = loop.time()
        last_rx_mono = connected_mono
        write_lock = asyncio.Lock()
        close_sent = False
        intentional_close = False
        registered_announced = False

        session: AgentSession | None = None
        my_conn_seq = 1

        if resumed_session is not None:
            session = resumed_session
            session.cancel_grace_timer()
            session.conn_seq += 1
            my_conn_seq = session.conn_seq
            old_writer = session.writer
            session.fail_all_pending("agent reconnected on new socket")
            session.writer = writer
            session.write_lock = write_lock
            session.closed = False
            session.status = "online"
            session.last_seen = utc_now_iso()
            try:
                if old_writer is not writer and not old_writer.is_closing():
                    old_writer.close()
            except Exception:
                pass
            logger.info("Agent WS resumed via lease: code=%s", session.code)

        async def send_raw_frame(opcode: int, payload: bytes = b"") -> None:
            nonlocal close_sent
            frame = encode_ws_frame(opcode, payload, fin=True)
            async with write_lock:
                if writer.is_closing():
                    raise ConnectionError("writer is closing")
                if opcode == OP_CLOSE:
                    if close_sent:
                        return
                    close_sent = True
                writer.write(frame)
                await writer.drain()

        async def send_close(code: int = 1000, reason: str = "") -> None:
            payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
            try:
                await send_raw_frame(OP_CLOSE, payload)
            except Exception:
                pass

        async def send_text_json(obj: dict[str, Any]) -> None:
            data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
            await send_raw_frame(OP_TEXT, data)

        async def watchdog() -> None:
            try:
                while not writer.is_closing():
                    await asyncio.sleep(5.0)
                    now = loop.time()
                    if (
                        session is None
                        and (now - connected_mono) > WS_REGISTER_TIMEOUT_SEC
                    ):
                        logger.warning(
                            "Closing unregistered agent WebSocket after timeout"
                        )
                        await send_close(1008, "registration timeout")
                        writer.close()
                        return
                    idle = now - last_rx_mono
                    if idle >= self.config.ws_idle_timeout:
                        logger.warning(
                            "Closing idle agent WebSocket session=%s (idle=%.1fs)",
                            session.code if session else "<unregistered>",
                            idle,
                        )
                        await send_close(1001, "idle timeout")
                        writer.close()
                        return
                    if idle >= self.config.ws_ping_interval:
                        try:
                            await send_raw_frame(OP_PING, b"ka")
                        except Exception:
                            writer.close()
                            return
            except asyncio.CancelledError:
                return

        watchdog_task = asyncio.create_task(watchdog())
        frag_opcode: int | None = None
        frag_chunks: list[bytes] = []
        frag_size = 0

        try:
            while True:
                frame = await self._read_ws_frame(reader)
                if frame is None:
                    break
                last_rx_mono = loop.time()
                if session is not None and session.conn_seq == my_conn_seq:
                    session.last_seen = utc_now_iso()
                fin, opcode, payload = frame

                if opcode == OP_PING:
                    await send_raw_frame(OP_PONG, payload)
                    continue
                if opcode == OP_PONG:
                    continue
                if opcode == OP_CLOSE:
                    reply_code = 1000
                    if len(payload) == 1:
                        reply_code = 1002
                    elif len(payload) >= 2:
                        client_code = struct.unpack("!H", payload[:2])[0]
                        if 1000 <= client_code <= 4999 and client_code not in (
                            1004,
                            1005,
                            1006,
                            1015,
                        ):
                            reply_code = client_code
                        else:
                            reply_code = 1002
                    await send_close(reply_code)
                    break

                if opcode in (OP_TEXT, OP_BINARY):
                    if frag_opcode is not None:
                        raise WSProtocolError(
                            1002,
                            "new data frame received before fragmented message ended",
                        )
                    if fin:
                        msg_opcode = opcode
                        msg_bytes = payload
                    else:
                        frag_opcode = opcode
                        frag_chunks = [payload]
                        frag_size = len(payload)
                        continue
                elif opcode == OP_CONTINUATION:
                    if frag_opcode is None:
                        raise WSProtocolError(1002, "unexpected continuation frame")
                    frag_size += len(payload)
                    if frag_size > MAX_WS_MESSAGE_BYTES:
                        raise WSProtocolError(1009, "reassembled message too large")
                    frag_chunks.append(payload)
                    if not fin:
                        continue
                    msg_opcode = frag_opcode
                    msg_bytes = b"".join(frag_chunks)
                    frag_opcode = None
                    frag_chunks.clear()
                    frag_size = 0
                else:
                    raise WSProtocolError(1002, f"unknown opcode {opcode:#x}")

                if msg_opcode == OP_BINARY:
                    raise WSProtocolError(1003, "binary frames not supported")

                try:
                    text = msg_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise WSProtocolError(
                        1007, "invalid UTF-8 in text frame"
                    ) from exc

                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    logger.warning("Ignoring non-JSON text message from probe")
                    continue

                if not isinstance(msg, dict):
                    continue

                msg_type = msg.get("type")

                if msg_type == "ping":
                    await send_text_json({"type": "pong"})
                    continue

                if msg_type == "bye":
                    intentional_close = True
                    if session is not None:
                        self._remove_session_permanent(session, "colleague_closed")
                    await send_close(1000, "bye")
                    break

                if msg_type == "register":
                    now_iso = utc_now_iso()
                    if session is None:
                        assert preallocated_code is not None
                        assert preallocated_lease is not None
                        session = AgentSession(
                            code=preallocated_code,
                            lease_token=preallocated_lease,
                            hostname=sanitize_meta(msg.get("hostname"), 256),
                            os_name=sanitize_meta(msg.get("os"), 64),
                            arch=sanitize_meta(msg.get("arch"), 64),
                            user=sanitize_meta(msg.get("user"), 128),
                            cwd=sanitize_meta(msg.get("cwd"), 1024),
                            connected_at=now_iso,
                            last_seen=now_iso,
                            writer=writer,
                            write_lock=write_lock,
                            status="online",
                            conn_seq=my_conn_seq,
                        )
                        self.sessions[session.code] = session
                        self.sessions_by_lease[session.lease_token] = session
                        registered_announced = True
                        logger.info(
                            "Agent registered: code=%s hostname=%s os=%s online=%d",
                            session.code,
                            session.hostname,
                            session.os_name,
                            self._online_session_count(),
                        )
                        await send_text_json(
                            {
                                "type": "registered",
                                "code": session.code,
                                "lease_token": session.lease_token,
                            }
                        )
                        self._broadcast_admin(
                            {
                                "type": "agent_connected",
                                "session": session.to_public_dict(),
                                "code": session.code,
                                "hostname": session.hostname,
                                "os": session.os_name,
                                "arch": session.arch,
                                "user": session.user,
                                "cwd": session.cwd,
                                "connected_at": session.connected_at,
                                "pending_invites": self._pending_invite_count(),
                            }
                        )
                    else:
                        if "hostname" in msg:
                            session.hostname = sanitize_meta(msg.get("hostname"), 256)
                        if "os" in msg:
                            session.os_name = sanitize_meta(msg.get("os"), 64)
                        if "arch" in msg:
                            session.arch = sanitize_meta(msg.get("arch"), 64)
                        if "user" in msg:
                            session.user = sanitize_meta(msg.get("user"), 128)
                        if "cwd" in msg:
                            session.cwd = sanitize_meta(msg.get("cwd"), 1024)
                        session.last_seen = now_iso
                        session.status = "online"

                        reply: dict[str, Any] = {
                            "type": "registered",
                            "code": session.code,
                            "lease_token": session.lease_token,
                        }
                        if resumed_session is not None:
                            reply["resumed"] = True
                        await send_text_json(reply)

                        if resumed_session is not None and not registered_announced:
                            registered_announced = True
                            self._broadcast_admin(
                                {
                                    "type": "agent_reconnected",
                                    "session": session.to_public_dict(),
                                    "code": session.code,
                                    "hostname": session.hostname,
                                    "os": session.os_name,
                                    "arch": session.arch,
                                    "user": session.user,
                                    "cwd": session.cwd,
                                    "pending_invites": self._pending_invite_count(),
                                }
                            )
                    continue

                if msg_type == "result":
                    if session is None:
                        continue
                    task_id = msg.get("id")
                    if not isinstance(task_id, str):
                        continue
                    fut = session.pending.pop(task_id, None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
                    continue

        except WSProtocolError as exc:
            logger.warning(
                "Agent WebSocket protocol error (code=%d): %s", exc.close_code, exc
            )
            await send_close(exc.close_code, str(exc))
        except (
            ConnectionResetError,
            ConnectionAbortedError,
            BrokenPipeError,
            ConnectionError,
            asyncio.IncompleteReadError,
        ):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Unexpected error in agent WebSocket session")
            await send_close(1011, "internal error")
        finally:
            watchdog_task.cancel()
            try:
                await watchdog_task
            except asyncio.CancelledError:
                pass

            if (
                session is not None
                and not intentional_close
                and not session.revoked
                and session.conn_seq == my_conn_seq
            ):
                # Unexpected TCP drop: enter reconnect grace window instead of killing lease
                session.status = "reconnecting"
                session.fail_all_pending("agent disconnected")
                grace_sec = self.config.lease_grace_sec
                logger.info(
                    "Agent dropped unexpectedly: code=%s entering %.0fs reconnect grace",
                    session.code,
                    grace_sec,
                )
                self._broadcast_admin(
                    {
                        "type": "agent_reconnecting",
                        "session": session.to_public_dict(),
                        "code": session.code,
                        "hostname": session.hostname,
                        "os": session.os_name,
                        "arch": session.arch,
                        "user": session.user,
                        "grace_sec": grace_sec,
                        "pending_invites": self._pending_invite_count(),
                    }
                )

                async def grace_expire(
                    target: AgentSession, expected_seq: int
                ) -> None:
                    try:
                        await asyncio.sleep(grace_sec)
                    except asyncio.CancelledError:
                        return
                    if (
                        not target.revoked
                        and target.conn_seq == expected_seq
                        and target.status == "reconnecting"
                    ):
                        self._remove_session_permanent(target, "lost_connection")

                session.cancel_grace_timer()
                session.grace_task = asyncio.create_task(
                    grace_expire(session, my_conn_seq)
                )

    async def _run_admin_ws_session(
        self, reader: asyncio.StreamReader, client: AdminClient
    ) -> None:
        loop = asyncio.get_running_loop()
        last_rx_mono = loop.time()

        # Send initial full snapshot right upon connection
        await client.send_json(
            {
                "type": "snapshot",
                "sessions": self._sorted_public_sessions(),
                "pending_invites": self._pending_invite_count(),
                "server_time": utc_now_iso(),
            }
        )

        async def watchdog() -> None:
            try:
                while not client.closed and not client.writer.is_closing():
                    await asyncio.sleep(5.0)
                    idle = loop.time() - last_rx_mono
                    if idle >= self.config.ws_idle_timeout:
                        logger.warning(
                            "Closing idle admin WS id=%s (idle=%.1fs)",
                            client.client_id,
                            idle,
                        )
                        await client.send_close(1001, "idle timeout")
                        client.writer.close()
                        return
                    if idle >= self.config.ws_ping_interval:
                        try:
                            await client.send_frame(OP_PING, b"ka")
                        except Exception:
                            client.writer.close()
                            return
            except asyncio.CancelledError:
                return

        watchdog_task = asyncio.create_task(watchdog())
        frag_opcode: int | None = None
        frag_chunks: list[bytes] = []
        frag_size = 0

        try:
            while True:
                frame = await self._read_ws_frame(reader)
                if frame is None:
                    break
                last_rx_mono = loop.time()
                fin, opcode, payload = frame

                if opcode == OP_PING:
                    await client.send_frame(OP_PONG, payload)
                    continue
                if opcode == OP_PONG:
                    continue
                if opcode == OP_CLOSE:
                    await client.send_close(1000)
                    break

                if opcode in (OP_TEXT, OP_BINARY):
                    if frag_opcode is not None:
                        raise WSProtocolError(1002, "interleaved data frame")
                    if fin:
                        msg_opcode = opcode
                        msg_bytes = payload
                    else:
                        frag_opcode = opcode
                        frag_chunks = [payload]
                        frag_size = len(payload)
                        continue
                elif opcode == OP_CONTINUATION:
                    if frag_opcode is None:
                        raise WSProtocolError(1002, "unexpected continuation frame")
                    frag_size += len(payload)
                    if frag_size > MAX_WS_MESSAGE_BYTES:
                        raise WSProtocolError(1009, "reassembled message too large")
                    frag_chunks.append(payload)
                    if not fin:
                        continue
                    msg_opcode = frag_opcode
                    msg_bytes = b"".join(frag_chunks)
                    frag_opcode = None
                    frag_chunks.clear()
                    frag_size = 0
                else:
                    raise WSProtocolError(1002, f"unknown opcode {opcode:#x}")

                if msg_opcode == OP_BINARY:
                    raise WSProtocolError(1003, "binary frames not supported")

                try:
                    msg = json.loads(msg_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

                if isinstance(msg, dict) and msg.get("type") == "ping":
                    await client.send_json({"type": "pong"})
        except WSProtocolError as exc:
            await client.send_close(exc.close_code, str(exc))
        except (
            ConnectionResetError,
            ConnectionAbortedError,
            BrokenPipeError,
            ConnectionError,
            asyncio.IncompleteReadError,
        ):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Unexpected error in admin WS session")
            await client.send_close(1011, "internal error")
        finally:
            watchdog_task.cancel()
            try:
                await watchdog_task
            except asyncio.CancelledError:
                pass


async def run_server(config: RelayConfig) -> None:
    server = RelayServer(config)
    await server.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except (NotImplementedError, RuntimeError):
            try:
                signal.signal(
                    sig, lambda _signum, _frame: loop.call_soon_threadsafe(stop_event.set)
                )
            except (ValueError, OSError):
                pass

    try:
        await stop_event.wait()
    except asyncio.CancelledError:
        pass
    finally:
        await server.stop()


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("RELAY_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stdout,
    )

    try:
        config = load_config()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    try:
        asyncio.run(run_server(config))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
