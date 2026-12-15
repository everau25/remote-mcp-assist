#!/usr/bin/env python3
"""Comprehensive local integration and protocol test suite for relay_server.py v3.0."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

RELAY_DIR = Path(__file__).resolve().parent
RELAY_SCRIPT = RELAY_DIR / "relay_server.py"
sys.path.insert(0, str(RELAY_DIR))

import relay_server  # noqa: E402

TEST_TOKEN = "test-admin-token-0123456789abcdef"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def build_client_ws_frame(
    opcode: int,
    payload: bytes = b"",
    fin: bool = True,
    masked: bool = True,
    override_len: int | None = None,
) -> bytes:
    b1 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    mask_bit = 0x80 if masked else 0x00
    length = len(payload) if override_len is None else override_len

    if length < 126:
        header = bytes((b1, mask_bit | length))
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", b1, mask_bit | 126, length)
    else:
        header = struct.pack("!BBQ", b1, mask_bit | 127, length)

    if masked:
        mask_key = secrets.token_bytes(4)
        masked_payload = relay_server.unmask_payload(payload, mask_key)
        return header + mask_key + masked_payload
    return header + payload


async def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        req_headers = {
            "Host": f"{host}:{port}",
            "Connection": "close",
        }
        if body:
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)

        lines = [f"{method} {path} HTTP/1.1"]
        for k, v in req_headers.items():
            lines.append(f"{k}: {v}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
        writer.write(raw)
        await writer.drain()

        header_blob = await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"), timeout=timeout
        )
        header_lines = header_blob[:-4].decode("iso-8859-1").split("\r\n")
        status_code = int(header_lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()

        if method.upper() == "HEAD":
            resp_body = b""
        elif "content-length" in resp_headers:
            cl = int(resp_headers["content-length"])
            resp_body = await asyncio.wait_for(
                relay_server.read_exact(reader, cl), timeout=timeout
            )
        else:
            resp_body = await asyncio.wait_for(reader.read(), timeout=timeout)
        return status_code, resp_headers, resp_body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class TestWSClient:
    def __init__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.reader = reader
        self.writer = writer

    @classmethod
    async def connect(
        cls,
        host: str,
        port: int,
        path: str = "/ws/agent",
        extra_headers: dict[str, str] | None = None,
        connection_header: str = "keep-alive, Upgrade",
    ) -> tuple[int, dict[str, str], "TestWSClient | None", bytes]:
        reader, writer = await asyncio.open_connection(host, port)
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + relay_server.WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            f"Connection: {connection_header}",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        writer.write(req)
        await writer.drain()

        header_blob = await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"), timeout=5.0
        )
        hdr_lines = header_blob[:-4].decode("iso-8859-1").split("\r\n")
        status = int(hdr_lines[0].split(" ", 2)[1])
        headers: dict[str, str] = {}
        for line in hdr_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if status != 101:
            cl = int(headers.get("content-length", "0"))
            body = await relay_server.read_exact(reader, cl) if cl else b""
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return status, headers, None, body

        assert headers.get("sec-websocket-accept") == expected_accept, (
            f"Bad Sec-WebSocket-Accept: {headers.get('sec-websocket-accept')} != {expected_accept}"
        )
        return 101, headers, cls(reader, writer), b""

    async def send_frame(
        self,
        opcode: int,
        payload: bytes = b"",
        fin: bool = True,
        masked: bool = True,
        override_len: int | None = None,
    ) -> None:
        self.writer.write(
            build_client_ws_frame(
                opcode, payload, fin=fin, masked=masked, override_len=override_len
            )
        )
        await self.writer.drain()

    async def send_json(self, obj: dict[str, Any]) -> None:
        data = json.dumps(obj).encode("utf-8")
        await self.send_frame(relay_server.OP_TEXT, data, fin=True, masked=True)

    async def recv_frame(self, timeout: float = 5.0) -> tuple[bool, int, bytes]:
        hdr = await asyncio.wait_for(
            relay_server.read_exact(self.reader, 2), timeout=timeout
        )
        b1, b2 = hdr[0], hdr[1]
        fin = (b1 & 0x80) != 0
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        assert not masked, "Server-to-client WS frames MUST NOT be masked"
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack(
                "!H",
                await asyncio.wait_for(
                    relay_server.read_exact(self.reader, 2), timeout=timeout
                ),
            )[0]
        elif length == 127:
            length = struct.unpack(
                "!Q",
                await asyncio.wait_for(
                    relay_server.read_exact(self.reader, 8), timeout=timeout
                ),
            )[0]
        payload = (
            await asyncio.wait_for(
                relay_server.read_exact(self.reader, length), timeout=timeout
            )
            if length > 0
            else b""
        )
        return fin, opcode, payload

    async def recv_json(self, timeout: float = 5.0) -> dict[str, Any]:
        fin, opcode, payload = await self.recv_frame(timeout=timeout)
        assert fin and opcode == relay_server.OP_TEXT, (
            f"Expected text frame, got fin={fin} op={opcode}"
        )
        return json.loads(payload.decode("utf-8"))

    async def close_abruptly(self) -> None:
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except Exception:
            pass


async def wait_for_admin_event(
    ws: TestWSClient, expected_type: str, timeout: float = 5.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    seen: list[str] = []
    while time.monotonic() < deadline:
        remaining = max(0.1, deadline - time.monotonic())
        msg = await ws.recv_json(timeout=remaining)
        seen.append(str(msg.get("type")))
        if msg.get("type") == expected_type:
            return msg
    raise AssertionError(f"Did not receive admin event {expected_type!r}; saw {seen}")


class _DummyWriter:
    def __init__(self, peer: tuple[str, int] | None) -> None:
        self._peer = peer

    def get_extra_info(self, name: str) -> Any:
        return self._peer if name == "peername" else None


def test_unit_helpers() -> None:
    assert relay_server.ALLOWED_TOOLS == {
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

    assert relay_server.clamp_timeout(None) == 45.0
    assert relay_server.clamp_timeout(1) == 5.0
    assert relay_server.clamp_timeout(0) == 5.0
    assert relay_server.clamp_timeout(45) == 45.0
    assert relay_server.clamp_timeout(80) == 80.0
    assert relay_server.clamp_timeout(120) == 80.0
    for bad in (True, False, "45", float("nan")):
        try:
            relay_server.clamp_timeout(bad)
            raise AssertionError(f"Expected ValueError for {bad!r}")
        except ValueError:
            pass

    assert relay_server.parse_invite_ttl(None, 900) == 900
    assert relay_server.parse_invite_ttl(300, 900) == 300
    for bad in (0, -5, 100000, True, "900"):
        try:
            relay_server.parse_invite_ttl(bad, 900)
            raise AssertionError(f"Expected ValueError for ttl {bad!r}")
        except ValueError:
            pass

    # Client IP extraction priority: CF-Connecting-IP > X-Forwarded-For[0] > peername
    w = _DummyWriter(("127.0.0.1", 55555))
    assert (
        relay_server.extract_client_ip(
            {"cf-connecting-ip": "1.2.3.4", "x-forwarded-for": "5.6.7.8, 9.9.9.9"},
            w,  # type: ignore[arg-type]
        )
        == "1.2.3.4"
    )
    assert (
        relay_server.extract_client_ip(
            {"x-forwarded-for": "5.6.7.8, 9.9.9.9"},
            w,  # type: ignore[arg-type]
        )
        == "5.6.7.8"
    )
    assert relay_server.extract_client_ip({}, w) == "127.0.0.1"  # type: ignore[arg-type]
    # trust_proxy=False must ignore forged CF-Connecting-IP and X-Forwarded-For
    w_lan = _DummyWriter(("192.168.1.50", 44444))
    assert (
        relay_server.extract_client_ip(
            {"cf-connecting-ip": "1.2.3.4", "x-forwarded-for": "5.6.7.8"},
            w_lan,  # type: ignore[arg-type]
            trust_proxy=False,
        )
        == "192.168.1.50"
    )

    # ScanRateLimiter sliding window, ban/unban, and bounded IP pruning
    lim = relay_server.ScanRateLimiter(
        limit=3, window_sec=10.0, ban_sec=30.0, max_tracked_ips=10
    )
    assert lim.check_banned("1.1.1.1", 100.0) == 0
    assert lim.record_strike("1.1.1.1", 100.0) is False
    assert lim.record_strike("1.1.1.1", 101.0) is False
    assert lim.record_strike("1.1.1.1", 102.0) is True
    assert lim.check_banned("1.1.1.1", 102.5) == 30
    assert lim.check_banned("1.1.1.1", 132.1) == 0

    # Sliding window expiry prevents false ban
    assert lim.record_strike("2.2.2.2", 200.0) is False
    assert lim.record_strike("2.2.2.2", 201.0) is False
    assert lim.record_strike("2.2.2.2", 215.0) is False  # previous 2 expired
    assert lim.check_banned("2.2.2.2", 215.0) == 0

    # Bounded RAM cap (50 distinct IPs pruned to <= 10)
    for i in range(50):
        lim.record_strike(f"10.0.0.{i}", 300.0 + i * 0.01)
    assert lim.tracked_count <= 10

    cfg = relay_server.RelayConfig(
        host="127.0.0.1",
        port=19443,
        admin_token=TEST_TOKEN,
        max_sessions=20,
        public_url="https://assist.example.test/",
    )
    assert cfg.ws_agent_url == "wss://assist.example.test/ws/agent"
    assert cfg.trust_proxy_enabled is True

    # Default template_dir auto-resolves to <repo>/probe
    expected_probe_dir = (RELAY_DIR.parent / "probe").resolve()
    assert Path(relay_server.default_template_dir()).resolve() == expected_probe_dir
    cfg_default = relay_server.load_config({"RELAY_ADMIN_TOKEN": TEST_TOKEN})
    assert Path(cfg_default.template_dir).resolve() == expected_probe_dir
    assert cfg_default.trust_proxy == "auto" and cfg_default.trust_proxy_enabled is True

    # RELAY_TRUST_PROXY auto / false / true behavior
    cfg_0000_auto = relay_server.load_config(
        {"RELAY_ADMIN_TOKEN": TEST_TOKEN, "RELAY_HOST": "0.0.0.0"}
    )
    assert cfg_0000_auto.trust_proxy == "auto" and cfg_0000_auto.trust_proxy_enabled is False
    cfg_loop_false = relay_server.load_config(
        {
            "RELAY_ADMIN_TOKEN": TEST_TOKEN,
            "RELAY_HOST": "127.0.0.1",
            "RELAY_TRUST_PROXY": "false",
        }
    )
    assert cfg_loop_false.trust_proxy == "false" and cfg_loop_false.trust_proxy_enabled is False
    cfg_0000_true = relay_server.load_config(
        {
            "RELAY_ADMIN_TOKEN": TEST_TOKEN,
            "RELAY_HOST": "0.0.0.0",
            "RELAY_TRUST_PROXY": "true",
        }
    )
    assert cfg_0000_true.trust_proxy == "true" and cfg_0000_true.trust_proxy_enabled is True

    # Private / Tailscale URL detection & proxy-bypass script generation
    for priv_url in (
        "http://192.168.1.10:19443",
        "http://100.64.1.5:19443",
        "http://100.127.255.254:19443",
        "http://10.0.0.5:19443",
        "http://172.16.0.1:19443",
        "http://172.31.255.1:19443",
        "http://127.0.0.1:19443",
        "http://localhost:19443",
        "http://workstation.local:19443",
    ):
        assert relay_server.is_private_or_local_url(priv_url) is True, priv_url
        sh = relay_server.build_sh_cmd(priv_url, "tok12345678")
        assert sh == f"curl -fsSL --noproxy '*' {priv_url}/sh/tok12345678 | python3 -"
        cmd_txt = relay_server.render_cmd_script(priv_url, "tok12345678").decode("utf-8")
        idx_clear = cmd_txt.index("[System.Net.WebRequest]::DefaultWebProxy = $null;")
        idx_try = cmd_txt.index("try { $s = irm $u -ErrorAction Stop }")
        assert "$origProxy = [System.Net.WebRequest]::DefaultWebProxy;" in cmd_txt
        assert idx_clear < idx_try, f"Expected direct-first proxy bypass for {priv_url}"
        assert "[System.Net.WebRequest]::DefaultWebProxy = $origProxy;" in cmd_txt

    for pub_url in (
        "https://assist.example.test",
        "http://203.0.113.10:19443",
        "http://100.128.0.1:19443",
        "http://172.32.0.1:19443",
    ):
        assert relay_server.is_private_or_local_url(pub_url) is False, pub_url
        sh = relay_server.build_sh_cmd(pub_url, "tok12345678")
        assert sh == f"curl -fsSL {pub_url}/sh/tok12345678 | python3 -"
        assert "--noproxy" not in sh
        cmd_txt = relay_server.render_cmd_script(pub_url, "tok12345678").decode("utf-8")
        idx_try = cmd_txt.index("try { $s = irm $u -ErrorAction Stop }")
        idx_clear = cmd_txt.index("[System.Net.WebRequest]::DefaultWebProxy = $null;")
        assert idx_try < idx_clear, f"Expected proxy-first with fallback clear for {pub_url}"

    mask = b"\x12\x34\x56\x78"
    for size in (0, 1, 2, 3, 4, 5, 17, 4096, 100000):
        plain = (
            b"\x00\x00" + os.urandom(max(0, size - 2))
            if size >= 2
            else b"\x00" * size
        )
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(plain))
        assert relay_server.unmask_payload(masked, mask) == plain
    print("[PASS] unit helpers (11 ALLOWED_TOOLS, ScanRateLimiter, trust_proxy, template_dir, LAN bypass, unmask)")


def test_startup_fail_fast() -> None:
    base_env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")}

    res_missing = subprocess.run(
        [sys.executable, str(RELAY_SCRIPT)],
        env=base_env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res_missing.returncode != 0
    assert "RELAY_ADMIN_TOKEN" in res_missing.stderr

    short_env = dict(base_env, RELAY_ADMIN_TOKEN="too-short-15chr")
    res_short = subprocess.run(
        [sys.executable, str(RELAY_SCRIPT)],
        env=short_env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res_short.returncode != 0
    assert "RELAY_ADMIN_TOKEN" in res_short.stderr
    print("[PASS] startup fail-fast validation (missing & <16 char token)")


async def wait_for_health(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            status, _, body = await http_request(
                host, port, "GET", "/health", timeout=2.0
            )
            if status == 200 and json.loads(body.decode("utf-8")).get("ok") is True:
                return
        except Exception as exc:
            last_err = exc
        await asyncio.sleep(0.1)
    raise RuntimeError(f"Relay server did not become healthy in time: {last_err}")


async def create_invite(
    host: str, port: int, auth_headers: dict[str, str], ttl_sec: int | None = None
) -> dict[str, Any]:
    body = (
        json.dumps({"ttl_sec": ttl_sec}).encode("utf-8")
        if ttl_sec is not None
        else b"{}"
    )
    st, _, resp = await http_request(
        host,
        port,
        "POST",
        "/api/invites",
        headers={**auth_headers, "Content-Type": "application/json"},
        body=body,
    )
    assert st == 200, f"POST /api/invites failed: {st} {resp!r}"
    return json.loads(resp.decode("utf-8"))


async def run_integration_tests() -> None:
    host = "127.0.0.1"
    port = pick_free_port()

    with tempfile.TemporaryDirectory() as tmp_tpl_dir:
        tpl_dir = Path(tmp_tpl_dir)
        # Write BOM-prefixed helper.ps1 to verify relay strips UTF-8 BOM for PS 5.1 `irm | iex`
        (tpl_dir / "helper.ps1").write_bytes(
            b"\xef\xbb\xbf"
            + (
                'param([string]$Invite="__INVITE_TOKEN__",[string]$Url="__RELAY_WS_URL__")\n'
                'Write-Output "CMD_SMOKE_OK|$Invite|$Url"\n'
            ).encode("utf-8")
        )
        (tpl_dir / "helper.py").write_text(
            'INVITE = "__INVITE_TOKEN__"\nURL = "__RELAY_WS_URL__"\nprint("ok", INVITE, URL)\n',
            encoding="utf-8",
        )

        env = dict(os.environ)
        env["RELAY_HOST"] = host
        env["RELAY_PORT"] = str(port)
        env["RELAY_ADMIN_TOKEN"] = TEST_TOKEN
        env["RELAY_MAX_SESSIONS"] = "2"
        env["RELAY_PUBLIC_URL"] = "https://assist.example.test"
        env["RELAY_TEMPLATE_DIR"] = str(tpl_dir)
        env["RELAY_LEASE_GRACE_SEC"] = "2"
        env["RELAY_SCAN_LIMIT"] = "3"
        env["RELAY_SCAN_BAN_SEC"] = "1.5"

        relay_log_path = tpl_dir / "relay.log"
        relay_log_file = relay_log_path.open("wb")
        proc = subprocess.Popen(
            [sys.executable, str(RELAY_SCRIPT)],
            env=env,
            stdout=relay_log_file,
            stderr=subprocess.STDOUT,
        )

        auth_headers = {"Authorization": f"Bearer {TEST_TOKEN}"}
        admin_ws: TestWSClient | None = None

        # Distinct synthetic client IPs for negative tests so unrelated steps stay isolated
        ip_counter = 10

        def fresh_ip_hdr() -> dict[str, str]:
            nonlocal ip_counter
            ip_counter += 1
            return {"CF-Connecting-IP": f"198.51.100.{ip_counter}"}

        try:
            await wait_for_health(host, port)

            # 1. GET /health without auth
            st, _, body = await http_request(host, port, "GET", "/health")
            assert st == 200 and json.loads(body) == {"ok": True, "active_sessions": 0}
            print("[PASS] GET /health without auth")

            # 2. 401 auth rejection on admin HTTP & WS endpoints + GET /api/info
            for method, path in (
                ("GET", "/api/info"),
                ("GET", "/api/sessions"),
                ("POST", "/api/invoke"),
                ("GET", "/api/invites"),
                ("POST", "/api/invites"),
                ("DELETE", "/api/invites/abcdefgh1234"),
                ("DELETE", "/api/sessions/123456"),
            ):
                st1, _, _ = await http_request(host, port, method, path)
                assert st1 == 401, f"Expected 401 no-auth on {method} {path}, got {st1}"
                st2, _, _ = await http_request(
                    host,
                    port,
                    method,
                    path,
                    headers={"Authorization": "Bearer wrong-token-000000000000"},
                )
                assert st2 == 401, f"Expected 401 bad-auth on {method} {path}, got {st2}"

            st_info_405, _, _ = await http_request(
                host, port, "POST", "/api/info", headers=auth_headers
            )
            assert st_info_405 == 405
            st_info, _, body_info = await http_request(
                host, port, "GET", "/api/info", headers=auth_headers
            )
            assert st_info == 200
            info_data = json.loads(body_info.decode("utf-8"))
            assert info_data["ok"] is True
            assert info_data["version"] == relay_server.SERVER_VERSION
            assert info_data["public_url"] == "https://assist.example.test"
            assert info_data["ws_agent_url"] == "wss://assist.example.test/ws/agent"
            assert info_data["trust_proxy"] is True
            assert info_data["active_sessions"] == 0
            assert info_data["pending_invites"] == 0
            assert info_data["invite_ttl_sec"] == relay_server.DEFAULT_INVITE_TTL_SEC

            st_adm_no, _, ws_no, _ = await TestWSClient.connect(host, port, "/ws/admin")
            assert st_adm_no == 401 and ws_no is None
            st_adm_bad, _, ws_bad, _ = await TestWSClient.connect(
                host,
                port,
                "/ws/admin",
                extra_headers={"Authorization": "Bearer wrong-token-000000000000"},
            )
            assert st_adm_bad == 401 and ws_bad is None
            print("[PASS] 401 auth rejection on all admin HTTP & /ws/admin endpoints + GET /api/info")

            # 3. Strict /ws/agent auth (403 Forbidden without valid invite or lease)
            for bad_path in (
                "/ws/agent",
                "/ws/agent?invite=nonexistent1234",
                "/ws/agent?lease=nonexistentlease1234",
                "/ws/agent?invite=abc12345&lease=def12345",
            ):
                st_f, _, ws_f, _ = await TestWSClient.connect(
                    host, port, bad_path, extra_headers=fresh_ip_hdr()
                )
                assert st_f == 403 and ws_f is None, f"Expected 403 on {bad_path}, got {st_f}"
            print("[PASS] strict /ws/agent auth (403 Forbidden on bare/invalid tokens)")

            # 4. Connect /ws/admin & verify snapshot + ping/pong
            st_adm, _, admin_ws, _ = await TestWSClient.connect(
                host, port, "/ws/admin", extra_headers=auth_headers
            )
            assert st_adm == 101 and admin_ws is not None
            snap = await admin_ws.recv_json()
            assert snap["type"] == "snapshot"
            assert snap["sessions"] == []
            assert snap["pending_invites"] == 0
            assert "server_time" in snap

            await admin_ws.send_json({"type": "ping"})
            assert await admin_ws.recv_json() == {"type": "pong"}
            await admin_ws.send_frame(relay_server.OP_PING, b"adm-ping")
            fin, op, payload = await admin_ws.recv_frame()
            assert fin and op == relay_server.OP_PONG and payload == b"adm-ping"
            print("[PASS] /ws/admin connect, snapshot, JSON & WS ping/pong")

            # 5. Per-IP anti-scan rate limiting (429 + Retry-After) & admin/health exemption
            inv_rate = await create_invite(host, port, auth_headers, ttl_sec=60)
            tok_rate = inv_rate["invite_token"]
            await wait_for_admin_event(admin_ws, "invite_created")

            scanner_hdr = {"CF-Connecting-IP": "203.0.113.99"}
            good_ip_hdr = {"X-Forwarded-For": "198.51.100.2, 10.0.0.1"}

            # 3 invalid public requests from scanner IP -> 410, 410, 403
            st_s1, _, _ = await http_request(host, port, "GET", "/s/invalidtoken01", headers=scanner_hdr)
            assert st_s1 == 410
            st_s2, _, _ = await http_request(host, port, "GET", "/go/invalidtoken02", headers=scanner_hdr)
            assert st_s2 == 410
            st_s3, _, _, _ = await TestWSClient.connect(
                host, port, "/ws/agent?invite=invalidtoken03", extra_headers=scanner_hdr
            )
            assert st_s3 == 403

            # 4th request from scanner IP -> 429 Too Many Requests with Retry-After (even on valid token!)
            st_429_s, hdr_429_s, body_429_s = await http_request(
                host, port, "GET", f"/s/{tok_rate}", headers=scanner_hdr
            )
            assert st_429_s == 429, f"Expected 429 on banned IP /s/, got {st_429_s}"
            assert int(hdr_429_s.get("retry-after", "0")) >= 1
            assert json.loads(body_429_s)["ok"] is False

            st_429_ws, hdr_429_ws, ws_429, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={tok_rate}", extra_headers=scanner_hdr
            )
            assert st_429_ws == 429 and ws_429 is None
            assert int(hdr_429_ws.get("retry-after", "0")) >= 1

            # Unrelated IP is NOT affected!
            st_other, _, _ = await http_request(
                host, port, "GET", f"/s/{tok_rate}", headers=good_ip_hdr
            )
            assert st_other == 200

            # /health, /ws/admin, and authenticated /api/* are NEVER rate-limited even from banned IP!
            st_h_ban, _, _ = await http_request(host, port, "GET", "/health", headers=scanner_hdr)
            assert st_h_ban == 200
            st_api_ban, _, _ = await http_request(
                host, port, "GET", "/api/sessions", headers={**auth_headers, **scanner_hdr}
            )
            assert st_api_ban == 200
            st_adm_ban, _, adm_ban_ws, _ = await TestWSClient.connect(
                host, port, "/ws/admin", extra_headers={**auth_headers, **scanner_hdr}
            )
            assert st_adm_ban == 101 and adm_ban_ws is not None
            await adm_ban_ws.close_abruptly()

            # Wait for 1.5s ban to expire -> scanner IP unbanned cleanly
            await asyncio.sleep(1.6)
            st_unban, _, _ = await http_request(
                host, port, "GET", f"/s/{tok_rate}", headers=scanner_hdr
            )
            assert st_unban == 200
            await http_request(host, port, "DELETE", f"/api/invites/{tok_rate}", headers=auth_headers)
            print("[PASS] per-IP anti-scan rate limiting (429 + Retry-After, exemption, auto-unban)")

            # 6. Invite TTL expiry & DELETE revocation
            inv_exp = await create_invite(host, port, auth_headers, ttl_sec=1)
            tok_exp = inv_exp["invite_token"]
            assert inv_exp["ok"] is True
            assert inv_exp["ttl_sec"] == 1
            assert inv_exp["web_url"] == f"https://assist.example.test/s/{tok_exp}"
            assert inv_exp["dl_cmd_url"] == f"https://assist.example.test/dl/{tok_exp}.cmd"
            assert inv_exp["ps_cmd"] == f"irm https://assist.example.test/go/{tok_exp} | iex"
            assert inv_exp["sh_cmd"] == f"curl -fsSL https://assist.example.test/sh/{tok_exp} | python3 -"
            assert tok_exp in inv_exp["share_text"]

            ev_created = await wait_for_admin_event(admin_ws, "invite_created")
            assert ev_created["invite_token"] == tok_exp

            await asyncio.sleep(1.2)
            for exp_path in (
                f"/s/{tok_exp}",
                f"/dl/{tok_exp}.cmd",
                f"/go/{tok_exp}",
                f"/sh/{tok_exp}",
            ):
                st_g, _, _ = await http_request(
                    host, port, "GET", exp_path, headers=fresh_ip_hdr()
                )
                assert st_g == 410, f"Expected 410 Gone on expired {exp_path}, got {st_g}"
            st_ws_exp, _, _, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={tok_exp}", extra_headers=fresh_ip_hdr()
            )
            assert st_ws_exp == 403

            inv_rev = await create_invite(host, port, auth_headers, ttl_sec=60)
            tok_rev = inv_rev["invite_token"]
            await wait_for_admin_event(admin_ws, "invite_created")
            st_list, _, body_list = await http_request(
                host, port, "GET", "/api/invites", headers=auth_headers
            )
            assert st_list == 200
            assert any(i["invite_token"] == tok_rev for i in json.loads(body_list)["invites"])

            st_del, _, body_del = await http_request(
                host, port, "DELETE", f"/api/invites/{tok_rev}", headers=auth_headers
            )
            assert st_del == 200 and json.loads(body_del)["revoked"] is True
            st_after, _, _ = await http_request(
                host, port, "GET", f"/s/{tok_rev}", headers=fresh_ip_hdr()
            )
            assert st_after == 410
            print("[PASS] invite TTL expiry (410/403) and GET/DELETE /api/invites")

            # 7. Preview-safe onboarding endpoints (/s/, /dl/*.cmd with dirty-proxy bypass, /go/, /sh/)
            # First run Windows cmd.exe + dead-proxy bypass smoke using a 60s invite
            if os.name == "nt":
                inv_cmd = await create_invite(host, port, auth_headers, ttl_sec=60)
                tok_cmd = inv_cmd["invite_token"]
                await wait_for_admin_event(admin_ws, "invite_created")
                local_cmd_bytes = relay_server.render_cmd_script(
                    f"http://{host}:{port}", tok_cmd
                )
                cmd_file = tpl_dir / "smoke.cmd"
                cmd_file.write_bytes(local_cmd_bytes)
                cmd_res = subprocess.run(
                    ["cmd.exe", "/c", str(cmd_file)],
                    input="\n",
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                assert cmd_res.returncode == 0, f"smoke.cmd failed: {cmd_res.stdout!r} {cmd_res.stderr!r}"
                assert f"CMD_SMOKE_OK|{tok_cmd}|wss://assist.example.test/ws/agent" in cmd_res.stdout, (
                    f"Missing marker in stdout={cmd_res.stdout!r} stderr={cmd_res.stderr!r}"
                )
                assert not cmd_res.stderr.strip(), f"Unexpected stderr from smoke.cmd: {cmd_res.stderr!r}"

                # Also verify dirty dead proxy auto-bypass retry succeeds!
                bypass_ps = (
                    "[System.Net.WebRequest]::DefaultWebProxy = "
                    "New-Object System.Net.WebProxy('http://127.0.0.1:1'); "
                    f"$u = 'http://{host}:{port}/go/{tok_cmd}'; $s = $null; "
                    "try { $s = irm $u -ErrorAction Stop } "
                    "catch { [System.Net.WebRequest]::DefaultWebProxy = $null; "
                    "try { $s = irm $u -ErrorAction Stop } catch { exit 1 } }; "
                    "if (-not $s) { exit 1 }; iex $s"
                )
                bypass_res = subprocess.run(
                    ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", bypass_ps],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                assert bypass_res.returncode == 0, f"proxy bypass failed: {bypass_res.stdout!r} {bypass_res.stderr!r}"
                assert f"CMD_SMOKE_OK|{tok_cmd}|wss://assist.example.test/ws/agent" in bypass_res.stdout, (
                    f"Missing bypass marker in stdout={bypass_res.stdout!r} stderr={bypass_res.stderr!r}"
                )

                await http_request(
                    host, port, "DELETE", f"/api/invites/{tok_cmd}", headers=auth_headers
                )

            # Use short ttl_sec=2 so we also prove lease_token works AFTER invite TTL expires!
            inv1 = await create_invite(host, port, auth_headers, ttl_sec=2)
            tok1 = inv1["invite_token"]
            await wait_for_admin_event(admin_ws, "invite_created")

            for _ in range(3):
                st_h, hdr_h, _ = await http_request(host, port, "HEAD", f"/s/{tok1}")
                assert st_h == 200
                assert hdr_h.get("x-robots-tag") == "noindex, nofollow"
                assert hdr_h.get("cache-control") == "no-store"

                st_s, hdr_s, body_s = await http_request(host, port, "GET", f"/s/{tok1}")
                assert st_s == 200 and "text/html" in hdr_s.get("content-type", "")
                html_txt = body_s.decode("utf-8")
                assert "<title>远程协助</title>" in html_txt
                assert "\u5de5\u7a0b\u5e08" not in html_txt and "\u540c\u4e8b" not in html_txt
                assert "红色按钮" not in html_txt and "图形小窗口" not in html_txt
                assert "双击运行后只会出现一个提示窗口，保持打开即可，弄完关掉窗口即自动断开" in html_txt
                assert "\u5de5\u7a0b\u5e08" not in inv1["share_text"] and "\u540c\u4e8b" not in inv1["share_text"]
                assert "请点开下面链接启动远程协助" in inv1["share_text"]
                assert f"/dl/{tok1}.cmd" in html_txt
                assert inv1["ps_cmd"] in html_txt
                assert inv1["sh_cmd"] in html_txt

                st_dl, hdr_dl, body_dl = await http_request(
                    host, port, "GET", f"/dl/{tok1}.cmd"
                )
                assert st_dl == 200
                assert 'filename="remote-assist.cmd"' in hdr_dl.get("content-disposition", "")
                assert not body_dl.startswith(b"\xef\xbb\xbf"), ".cmd must NOT have UTF-8 BOM"
                assert b"\r\n" in body_dl
                dl_txt = body_dl.decode("utf-8")
                assert dl_txt.startswith("@echo off\r\nchcp 65001 >nul\r\n")
                assert "title 远程协助" in dl_txt
                assert "正在连接远程协助，请稍候..." in dl_txt
                assert "[System.Net.WebRequest]::DefaultWebProxy = $null" in dl_txt
                assert f"https://assist.example.test/go/{tok1}" in dl_txt
                assert "连接失败：链接可能已过期或已被使用，请联系对方重新发送。" in dl_txt

                st_go, hdr_go, body_go = await http_request(host, port, "GET", f"/go/{tok1}")
                assert st_go == 200
                assert hdr_go.get("content-type") == "text/plain; charset=utf-8"
                assert not body_go.startswith(b"\xef\xbb\xbf"), "BOM must be stripped for PS 5.1 irm|iex!"
                go_txt = body_go.decode("utf-8")
                assert tok1 in go_txt and "wss://assist.example.test/ws/agent" in go_txt
                assert "__INVITE_TOKEN__" not in go_txt and "__RELAY_WS_URL__" not in go_txt

                st_sh, hdr_sh, body_sh = await http_request(host, port, "GET", f"/sh/{tok1}")
                assert st_sh == 200
                sh_txt = body_sh.decode("utf-8")
                assert tok1 in sh_txt and "wss://assist.example.test/ws/agent" in sh_txt
                assert "__INVITE_TOKEN__" not in sh_txt

            print("[PASS] preview-safe /s/, /dl/*.cmd (dirty-proxy bypass + cmd.exe smoke), /go/ (no BOM), /sh/")

            # 8. Atomic WS invite consume -> lease_token issuance -> second invite reuse = 403
            st_ws1, _, ws1, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={tok1}"
            )
            assert st_ws1 == 101 and ws1 is not None

            st_reuse, _, ws_reuse, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={tok1}", extra_headers=fresh_ip_hdr()
            )
            assert st_reuse == 403 and ws_reuse is None
            st_gone, _, body_gone = await http_request(
                host, port, "GET", f"/s/{tok1}", headers=fresh_ip_hdr()
            )
            assert st_gone == 410
            gone_txt = body_gone.decode("utf-8")
            assert "链接已失效" in gone_txt
            assert "\u5de5\u7a0b\u5e08" not in gone_txt and "\u540c\u4e8b" not in gone_txt

            await ws1.send_json(
                {
                    "type": "register",
                    "hostname": "remote-win11",
                    "os": "windows",
                    "arch": "amd64",
                    "user": "alice",
                    "cwd": "C:\\Users\\alice",
                }
            )
            reg1 = await ws1.recv_json()
            assert reg1["type"] == "registered"
            code1 = reg1["code"]
            lease1 = reg1["lease_token"]
            assert isinstance(code1, str) and len(code1) == 6 and code1.isdigit()
            assert isinstance(lease1, str) and len(lease1) == 64

            ev_conn = await wait_for_admin_event(admin_ws, "agent_connected")
            assert ev_conn["code"] == code1
            assert ev_conn["hostname"] == "remote-win11"
            assert "lease_token" not in json.dumps(ev_conn)

            st, _, body = await http_request(host, port, "GET", "/health")
            assert st == 200 and json.loads(body) == {"ok": True, "active_sessions": 1}

            st, _, body = await http_request(
                host, port, "GET", "/api/sessions", headers=auth_headers
            )
            assert st == 200
            sessions = json.loads(body)["sessions"]
            assert len(sessions) == 1
            s0 = sessions[0]
            assert s0["code"] == code1 and s0["status"] == "online"
            assert "lease_token" not in s0
            datetime.fromisoformat(s0["connected_at"].replace("Z", "+00:00"))
            datetime.fromisoformat(s0["last_seen"].replace("Z", "+00:00"))
            print(f"[PASS] atomic invite consumption, lease issuance, agent_connected (code={code1})")

            # 9. RFC 6455 framing + ALL v2.1 tools incl. 1 MiB base64 file_write_chunk (~1.33 MiB)
            await ws1.send_json({"type": "ping"})
            assert await ws1.recv_json() == {"type": "pong"}

            frag_msg = json.dumps({"type": "ping"}).encode("utf-8")
            await ws1.send_frame(relay_server.OP_TEXT, frag_msg[:6], fin=False, masked=True)
            await ws1.send_frame(relay_server.OP_PING, b"mid-frag", fin=True, masked=True)
            await ws1.send_frame(
                relay_server.OP_CONTINUATION, frag_msg[6:], fin=True, masked=True
            )
            fin, op, payload = await ws1.recv_frame()
            assert fin and op == relay_server.OP_PONG and payload == b"mid-frag"
            assert await ws1.recv_json() == {"type": "pong"}

            one_mb_b64 = base64.b64encode(os.urandom(1024 * 1024)).decode("ascii")
            for tool_name, tool_args, mock_resp in (
                ("quick_diagnose", {"event_count": 5}, {"ok": True, "data": {"is_admin": False}}),
                ("edit_file", {"path": "a.ini", "old_text": "x", "new_text": "y"}, {"ok": True, "data": {"replacements": 1}}),
                ("file_write_chunk", {"path": "big.bin", "offset": 0, "data_b64": one_mb_b64, "truncate": True}, {"ok": True, "data": {"bytes_written": 1048576}}),
                ("file_read_chunk", {"path": "big.bin", "offset": 0, "length": 1048576}, {"ok": True, "data": {"data_b64": one_mb_b64, "eof": True}}),
                ("job_status", {"job_id": "j-1"}, {"ok": True, "data": {"status": "running", "job_id": "j-1"}}),
                ("job_cancel", {"job_id": "j-1"}, {"ok": True, "data": {"job_id": "j-1", "cancelled": True}}),
                ("read_file", {"path": "nope"}, {"ok": False, "error": "permission denied"}),
            ):
                inv_task = asyncio.create_task(
                    http_request(
                        host,
                        port,
                        "POST",
                        "/api/invoke",
                        headers={**auth_headers, "Content-Type": "application/json"},
                        body=json.dumps(
                            {"code": code1, "tool": tool_name, "args": tool_args}
                        ).encode("utf-8"),
                    )
                )
                task_msg = await ws1.recv_json()
                assert task_msg["type"] == "task" and task_msg["tool"] == tool_name
                if tool_name == "file_write_chunk":
                    assert task_msg["args"]["data_b64"] == one_mb_b64
                await ws1.send_json({"type": "result", "id": task_msg["id"], **mock_resp})
                st_r, _, body_r = await inv_task
                assert st_r == 200
                parsed_r = json.loads(body_r.decode("utf-8"))
                assert parsed_r["ok"] == mock_resp["ok"]
                if mock_resp["ok"]:
                    assert parsed_r["data"] == mock_resp["data"]
                else:
                    assert parsed_r["error"] == mock_resp["error"]

            ev_ts = await wait_for_admin_event(admin_ws, "task_started")
            assert ev_ts["code"] == code1
            ev_tf = await wait_for_admin_event(admin_ws, "task_finished")
            assert ev_tf["code"] == code1

            # Concurrent invokes out of order
            inv_a = asyncio.create_task(
                http_request(
                    host,
                    port,
                    "POST",
                    "/api/invoke",
                    headers={**auth_headers, "Content-Type": "application/json"},
                    body=json.dumps({"code": code1, "tool": "run_command", "args": {"command": "echo A"}}).encode(),
                )
            )
            inv_b = asyncio.create_task(
                http_request(
                    host,
                    port,
                    "POST",
                    "/api/invoke",
                    headers={**auth_headers, "Content-Type": "application/json"},
                    body=json.dumps({"code": code1, "tool": "run_command", "args": {"command": "echo B"}}).encode(),
                )
            )
            t1 = await ws1.recv_json()
            t2 = await ws1.recv_json()
            await ws1.send_json({"type": "result", "id": t2["id"], "ok": True, "data": {"cmd": t2["args"]["command"]}})
            await ws1.send_json({"type": "result", "id": t1["id"], "ok": True, "data": {"cmd": t1["args"]["command"]}})
            st_a, _, body_a = await inv_a
            st_b, _, body_b = await inv_b
            assert st_a == 200 and json.loads(body_a) == {"ok": True, "data": {"cmd": "echo A"}}
            assert st_b == 200 and json.loads(body_b) == {"ok": True, "data": {"cmd": "echo B"}}

            # Unknown code 404 & disallowed tool 400
            st_404, _, _ = await http_request(
                host,
                port,
                "POST",
                "/api/invoke",
                headers={**auth_headers, "Content-Type": "application/json"},
                body=json.dumps({"code": "999999", "tool": "system_info"}).encode(),
            )
            assert st_404 == 404
            st_400, _, _ = await http_request(
                host,
                port,
                "POST",
                "/api/invoke",
                headers={**auth_headers, "Content-Type": "application/json"},
                body=json.dumps({"code": code1, "tool": "screenshot"}).encode(),
            )
            assert st_400 == 400
            print("[PASS] RFC 6455 framing, v2.1 tools (quick_diagnose/edit_file/1MiB chunked transfer), concurrency")

            # 10. Lease reconnect AFTER original invite TTL (2s) expired!
            await asyncio.sleep(2.1)

            inflight = asyncio.create_task(
                http_request(
                    host,
                    port,
                    "POST",
                    "/api/invoke",
                    headers={**auth_headers, "Content-Type": "application/json"},
                    body=json.dumps({"code": code1, "tool": "run_command", "args": {"command": "wait"}}).encode(),
                )
            )
            await ws1.recv_json()
            await ws1.close_abruptly()

            st_drop, _, _ = await inflight
            assert st_drop == 502

            ev_reconn_start = await wait_for_admin_event(admin_ws, "agent_reconnecting")
            assert ev_reconn_start["code"] == code1

            st_s, _, body_s = await http_request(
                host, port, "GET", "/api/sessions", headers=auth_headers
            )
            assert json.loads(body_s)["sessions"][0]["status"] == "reconnecting"
            st_h, _, body_h = await http_request(host, port, "GET", "/health")
            assert json.loads(body_h) == {"ok": True, "active_sessions": 0}
            st_503, _, _ = await http_request(
                host,
                port,
                "POST",
                "/api/invoke",
                headers={**auth_headers, "Content-Type": "application/json"},
                body=json.dumps({"code": code1, "tool": "system_info"}).encode(),
            )
            assert st_503 == 503

            st_r, _, ws1_resumed, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?lease={lease1}"
            )
            assert st_r == 101 and ws1_resumed is not None
            await ws1_resumed.send_json(
                {
                    "type": "register",
                    "hostname": "remote-win11",
                    "os": "windows",
                    "arch": "amd64",
                    "user": "alice",
                    "cwd": "C:\\Users\\alice",
                }
            )
            reg_resumed = await ws1_resumed.recv_json()
            assert reg_resumed["type"] == "registered"
            assert reg_resumed["code"] == code1
            assert reg_resumed["lease_token"] == lease1
            assert reg_resumed.get("resumed") is True

            ev_reconn = await wait_for_admin_event(admin_ws, "agent_reconnected")
            assert ev_reconn["code"] == code1
            print("[PASS] lease reconnect after invite TTL expired + agent_reconnecting/reconnected")

            # 11. STRICT SINGLE-SESSION ANTI-CROSS-TALK:
            #     Probe A (ws1_resumed) online + unused extra Invite C -> Probe B connects with Invite B
            #     => Probe A immediately kicked (replaced_by_new_session), in-flight fails 502,
            #        lease1 revoked (403), Invite C revoked (410/403), active_sessions == 1!
            inv_b_rec = await create_invite(host, port, auth_headers, ttl_sec=60)
            inv_c_rec = await create_invite(host, port, auth_headers, ttl_sec=60)
            tok_b = inv_b_rec["invite_token"]
            tok_c = inv_c_rec["invite_token"]

            inflight_replaced = asyncio.create_task(
                http_request(
                    host,
                    port,
                    "POST",
                    "/api/invoke",
                    headers={**auth_headers, "Content-Type": "application/json"},
                    body=json.dumps({"code": code1, "tool": "run_command", "args": {"command": "old"}}).encode(),
                )
            )
            await ws1_resumed.recv_json()

            st_ws_b, _, ws_b, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={tok_b}"
            )
            assert st_ws_b == 101 and ws_b is not None

            # Probe A receives immediate kick & its in-flight invoke fails promptly with 502
            st_rep_inv, _, _ = await inflight_replaced
            assert st_rep_inv == 502
            kick_a = await ws1_resumed.recv_json()
            assert kick_a == {"type": "kick", "reason": "replaced_by_new_session"}
            await ws1_resumed.close_abruptly()

            ev_rep = await wait_for_admin_event(admin_ws, "agent_disconnected")
            assert ev_rep["code"] == code1
            assert ev_rep["reason"] == "replaced_by_new_session"
            assert ev_rep["reason_zh"] == "已切换为新连接"
            assert ev_rep["pending_invites"] == 0

            # Extra unused Invite C is revoked & old lease1 is revoked
            st_c_gone, _, _ = await http_request(
                host, port, "GET", f"/s/{tok_c}", headers=fresh_ip_hdr()
            )
            assert st_c_gone == 410
            st_l1_rev, _, _, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?lease={lease1}", extra_headers=fresh_ip_hdr()
            )
            assert st_l1_rev == 403
            st_invs, _, body_invs = await http_request(
                host, port, "GET", "/api/invites", headers=auth_headers
            )
            assert st_invs == 200 and json.loads(body_invs)["pending_invites"] == 0

            # Probe B registers -> only 1 active session exists
            await ws_b.send_json(
                {"type": "register", "hostname": "probe-b", "os": "windows", "arch": "amd64", "user": "bob", "cwd": "C:\\"}
            )
            reg_b = await ws_b.recv_json()
            code_b = reg_b["code"]
            lease_b = reg_b["lease_token"]
            assert code_b != code1
            await wait_for_admin_event(admin_ws, "agent_connected")

            st_h, _, body_h = await http_request(host, port, "GET", "/health")
            assert json.loads(body_h) == {"ok": True, "active_sessions": 1}
            st_s, _, body_s = await http_request(host, port, "GET", "/api/sessions", headers=auth_headers)
            sess_after_b = json.loads(body_s)["sessions"]
            assert len(sess_after_b) == 1 and sess_after_b[0]["code"] == code_b

            # Also verify replacing a RECONNECTING session cancels its grace timer cleanly
            await ws_b.close_abruptly()
            await wait_for_admin_event(admin_ws, "agent_reconnecting")
            inv_d_rec = await create_invite(host, port, auth_headers, ttl_sec=60)
            st_ws_d, _, ws_d, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={inv_d_rec['invite_token']}"
            )
            assert st_ws_d == 101 and ws_d is not None
            ev_rep_b = await wait_for_admin_event(admin_ws, "agent_disconnected")
            assert ev_rep_b["code"] == code_b and ev_rep_b["reason"] == "replaced_by_new_session"
            st_lb_rev, _, _, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?lease={lease_b}", extra_headers=fresh_ip_hdr()
            )
            assert st_lb_rev == 403
            await ws_d.send_json(
                {"type": "register", "hostname": "probe-d", "os": "linux", "arch": "x86_64", "user": "dave", "cwd": "/tmp"}
            )
            reg_d = await ws_d.recv_json()
            code_d = reg_d["code"]
            lease_d = reg_d["lease_token"]
            await wait_for_admin_event(admin_ws, "agent_connected")
            print("[PASS] strict single-session anti-cross-talk (online & reconnecting kick + invite/lease revoke)")

            # 12. Colleague bye -> immediate teardown & lease revocation
            await ws_d.send_json({"type": "bye"})
            _, op_bye, _ = await ws_d.recv_frame()
            assert op_bye == relay_server.OP_CLOSE
            await ws_d.close_abruptly()

            ev_bye = await wait_for_admin_event(admin_ws, "agent_disconnected")
            assert ev_bye["code"] == code_d
            assert ev_bye["reason"] == "colleague_closed"
            assert ev_bye["reason_zh"] == "对方已主动断开"

            st_revoked, _, _, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?lease={lease_d}", extra_headers=fresh_ip_hdr()
            )
            assert st_revoked == 403
            st_s, _, body_s = await http_request(
                host, port, "GET", "/api/sessions", headers=auth_headers
            )
            assert json.loads(body_s) == {"sessions": []}
            print("[PASS] colleague bye -> immediate disconnect & lease revocation")

            # 13. Admin kick via DELETE /api/sessions/{code}
            inv2 = await create_invite(host, port, auth_headers, ttl_sec=60)
            st_ws2, _, ws2, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={inv2['invite_token']}"
            )
            assert st_ws2 == 101 and ws2 is not None
            await ws2.send_json(
                {"type": "register", "hostname": "kick-host", "os": "linux", "arch": "x86_64", "user": "bob", "cwd": "/tmp"}
            )
            reg2 = await ws2.recv_json()
            code2 = reg2["code"]
            lease2 = reg2["lease_token"]
            await wait_for_admin_event(admin_ws, "agent_connected")

            st_kick, _, body_kick = await http_request(
                host, port, "DELETE", f"/api/sessions/{code2}", headers=auth_headers
            )
            assert st_kick == 200 and json.loads(body_kick)["disconnected"] is True

            kick_msg = await ws2.recv_json()
            assert kick_msg == {"type": "kick", "reason": "engineer_closed"}
            await ws2.close_abruptly()

            ev_kick = await wait_for_admin_event(admin_ws, "agent_disconnected")
            assert ev_kick["code"] == code2
            assert ev_kick["reason"] == "admin_kicked"
            assert ev_kick["reason_zh"] == "已主动断开"

            st_l2, _, _, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?lease={lease2}", extra_headers=fresh_ip_hdr()
            )
            assert st_l2 == 403
            print("[PASS] DELETE /api/sessions/{code} sends kick, revokes lease, broadcasts admin_kicked")

            # 14. Grace timeout expiry -> lost_connection
            inv3 = await create_invite(host, port, auth_headers, ttl_sec=60)
            st_ws3, _, ws3, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={inv3['invite_token']}"
            )
            assert st_ws3 == 101 and ws3 is not None
            await ws3.send_json(
                {"type": "register", "hostname": "drop-host", "os": "darwin", "arch": "arm64", "user": "carol", "cwd": "/Users/carol"}
            )
            reg3 = await ws3.recv_json()
            code3 = reg3["code"]
            lease3 = reg3["lease_token"]
            await wait_for_admin_event(admin_ws, "agent_connected")

            await ws3.close_abruptly()
            ev_re3 = await wait_for_admin_event(admin_ws, "agent_reconnecting")
            assert ev_re3["code"] == code3

            ev_lost = await wait_for_admin_event(
                admin_ws, "agent_disconnected", timeout=5.0
            )
            assert ev_lost["code"] == code3
            assert ev_lost["reason"] == "lost_connection"
            assert ev_lost["reason_zh"] == "对方网络中断超时"

            st_l3, _, _, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?lease={lease3}", extra_headers=fresh_ip_hdr()
            )
            assert st_l3 == 403
            print("[PASS] grace timer expiry destroys session & broadcasts lost_connection")

            # 15. Timeout clamping (5s -> 504) & RFC 6455 protocol guards (>2MB -> 1009, unmasked -> 1002)
            inv_t = await create_invite(host, port, auth_headers, ttl_sec=60)
            st_t, _, wst, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={inv_t['invite_token']}"
            )
            assert st_t == 101 and wst is not None
            await wst.send_json(
                {"type": "register", "hostname": "timeout-host", "os": "linux", "arch": "x64", "user": "u1", "cwd": "/"}
            )
            code_t = (await wst.recv_json())["code"]

            t0 = time.monotonic()
            inv_to = asyncio.create_task(
                http_request(
                    host,
                    port,
                    "POST",
                    "/api/invoke",
                    headers={**auth_headers, "Content-Type": "application/json"},
                    body=json.dumps(
                        {"code": code_t, "tool": "run_command", "args": {"command": "hang"}, "timeout_sec": 1}
                    ).encode(),
                )
            )
            await wst.recv_json()
            st_504, _, body_504 = await inv_to
            elapsed = time.monotonic() - t0
            assert st_504 == 504 and elapsed >= 4.7 and json.loads(body_504)["ok"] is False
            await wst.send_json({"type": "bye"})
            await wst.recv_frame()
            await wst.close_abruptly()
            await asyncio.sleep(0.05)

            inv_big = await create_invite(host, port, auth_headers, ttl_sec=60)
            st_big, _, ws_big, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={inv_big['invite_token']}"
            )
            assert st_big == 101 and ws_big is not None
            await ws_big.send_frame(
                relay_server.OP_TEXT,
                payload=b"",
                fin=True,
                masked=True,
                override_len=relay_server.MAX_WS_FRAME_BYTES + 1,
            )
            _, op_big, pl_big = await ws_big.recv_frame()
            assert op_big == relay_server.OP_CLOSE and struct.unpack("!H", pl_big[:2])[0] == 1009
            await ws_big.close_abruptly()
            await asyncio.sleep(0.05)

            inv_unm = await create_invite(host, port, auth_headers, ttl_sec=60)
            st_unm, _, ws_unm, _ = await TestWSClient.connect(
                host, port, f"/ws/agent?invite={inv_unm['invite_token']}"
            )
            assert st_unm == 101 and ws_unm is not None
            await ws_unm.send_frame(
                relay_server.OP_TEXT, payload=b"unmasked", fin=True, masked=False
            )
            _, op_unm, pl_unm = await ws_unm.recv_frame()
            assert op_unm == relay_server.OP_CLOSE and struct.unpack("!H", pl_unm[:2])[0] == 1002
            await ws_unm.close_abruptly()
            print(
                f"[PASS] timeout clamp ({elapsed:.2f}s -> 504) & RFC 6455 guards (1009/1002)"
            )

        finally:
            if admin_ws is not None:
                await admin_ws.close_abruptly()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            relay_log_file.close()


async def run_v3_network_modes_tests() -> None:
    """Verify v3.0 features: default ../probe template_dir, dynamic Host public_url, LAN/Tailscale bypass, trust_proxy."""
    auth_headers = {"Authorization": f"Bearer {TEST_TOKEN}"}

    # A. 0.0.0.0 + omitted RELAY_PUBLIC_URL + omitted RELAY_TEMPLATE_DIR + RELAY_TRUST_PROXY=auto
    port_dyn = pick_free_port()
    base_env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")}
    env_dyn = dict(
        base_env,
        RELAY_HOST="0.0.0.0",
        RELAY_PORT=str(port_dyn),
        RELAY_ADMIN_TOKEN=TEST_TOKEN,
        RELAY_TRUST_PROXY="auto",
        RELAY_SCAN_LIMIT="2",
        RELAY_SCAN_BAN_SEC="1.5",
    )
    proc_dyn = subprocess.Popen(
        [sys.executable, str(RELAY_SCRIPT)],
        env=env_dyn,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        await wait_for_health("127.0.0.1", port_dyn)

        # 1. Dynamic Host-header resolution for pure-IP VPS (ignores forged X-Forwarded-Proto since trust_proxy=False)
        vps_host = f"203.0.113.10:{port_dyn}"
        st_info, _, body_info = await http_request(
            "127.0.0.1",
            port_dyn,
            "GET",
            "/api/info",
            headers={**auth_headers, "Host": vps_host, "X-Forwarded-Proto": "https"},
        )
        assert st_info == 200
        info = json.loads(body_info.decode("utf-8"))
        assert info["ok"] is True
        assert info["version"] == relay_server.SERVER_VERSION
        assert info["public_url"] == f"http://{vps_host}"
        assert info["ws_agent_url"] == f"ws://{vps_host}/ws/agent"
        assert info["trust_proxy"] is False

        # Pure-IP invite via Host header (no --noproxy) + default ../probe template auto-resolution
        st_inv_vps, _, body_inv_vps = await http_request(
            "127.0.0.1",
            port_dyn,
            "POST",
            "/api/invites",
            headers={**auth_headers, "Host": vps_host, "Content-Type": "application/json"},
            body=b'{"ttl_sec": 60}',
        )
        assert st_inv_vps == 200
        inv_vps = json.loads(body_inv_vps.decode("utf-8"))
        tok_vps = inv_vps["invite_token"]
        assert inv_vps["web_url"] == f"http://{vps_host}/s/{tok_vps}"
        assert inv_vps["dl_cmd_url"] == f"http://{vps_host}/dl/{tok_vps}.cmd"
        assert inv_vps["ps_cmd"] == f"irm http://{vps_host}/go/{tok_vps} | iex"
        assert inv_vps["sh_cmd"] == f"curl -fsSL http://{vps_host}/sh/{tok_vps} | python3 -"
        assert "--noproxy" not in inv_vps["sh_cmd"]

        # Verify default template_dir auto-resolved to <repo>/probe and served real helper.ps1 & helper.py
        st_go, _, body_go = await http_request(
            "127.0.0.1", port_dyn, "GET", f"/go/{tok_vps}", headers={"Host": vps_host}
        )
        assert st_go == 200 and not body_go.startswith(b"\xef\xbb\xbf")
        go_txt = body_go.decode("utf-8")
        assert tok_vps in go_txt and f"ws://{vps_host}/ws/agent" in go_txt
        assert "__INVITE_TOKEN__" not in go_txt and "__RELAY_WS_URL__" not in go_txt
        assert "ClientWebSocket" in go_txt

        st_sh, _, body_sh = await http_request(
            "127.0.0.1", port_dyn, "GET", f"/sh/{tok_vps}", headers={"Host": vps_host}
        )
        assert st_sh == 200
        sh_txt = body_sh.decode("utf-8")
        assert tok_vps in sh_txt and f"ws://{vps_host}/ws/agent" in sh_txt
        assert "__INVITE_TOKEN__" not in sh_txt and "__RELAY_WS_URL__" not in sh_txt
        assert "StdlibWebSocketClient" in sh_txt

        # Verify pure-IP WS handshake & invoke works end-to-end
        st_ws_vps, _, ws_vps, _ = await TestWSClient.connect(
            "127.0.0.1", port_dyn, f"/ws/agent?invite={tok_vps}"
        )
        assert st_ws_vps == 101 and ws_vps is not None
        await ws_vps.send_json(
            {"type": "register", "hostname": "vps-peer", "os": "linux", "arch": "x86_64", "user": "u", "cwd": "/"}
        )
        reg_vps = await ws_vps.recv_json()
        assert reg_vps["type"] == "registered" and len(reg_vps["code"]) == 6
        await ws_vps.send_json({"type": "bye"})
        await ws_vps.recv_frame()
        await ws_vps.close_abruptly()
        print("[PASS] v3.0 default ../probe template_dir + dynamic pure-IP Host resolution + WS flow")

        # 2. LAN & Tailscale private Host headers -> direct-first proxy-bypass .cmd and --noproxy '*' sh_cmd
        for priv_host in (f"192.168.1.10:{port_dyn}", f"100.64.1.5:{port_dyn}"):
            st_p, _, body_p = await http_request(
                "127.0.0.1",
                port_dyn,
                "POST",
                "/api/invites",
                headers={**auth_headers, "Host": priv_host, "Content-Type": "application/json"},
                body=b'{"ttl_sec": 60}',
            )
            assert st_p == 200
            inv_p = json.loads(body_p.decode("utf-8"))
            tok_p = inv_p["invite_token"]
            assert inv_p["web_url"] == f"http://{priv_host}/s/{tok_p}"
            assert inv_p["sh_cmd"] == f"curl -fsSL --noproxy '*' http://{priv_host}/sh/{tok_p} | python3 -"

            st_dl, _, body_dl = await http_request(
                "127.0.0.1", port_dyn, "GET", f"/dl/{tok_p}.cmd", headers={"Host": priv_host}
            )
            assert st_dl == 200
            dl_txt = body_dl.decode("utf-8")
            assert f"http://{priv_host}/go/{tok_p}" in dl_txt
            idx_clear = dl_txt.index("[System.Net.WebRequest]::DefaultWebProxy = $null;")
            idx_try = dl_txt.index("try { $s = irm $u -ErrorAction Stop }")
            assert idx_clear < idx_try, f"Expected direct-first proxy bypass in .cmd for {priv_host}"
            assert "$origProxy = [System.Net.WebRequest]::DefaultWebProxy;" in dl_txt
            assert "[System.Net.WebRequest]::DefaultWebProxy = $origProxy;" in dl_txt

            st_s, _, body_s = await http_request(
                "127.0.0.1", port_dyn, "GET", f"/s/{tok_p}", headers={"Host": priv_host}
            )
            assert st_s == 200
            assert "--noproxy &#x27;*&#x27;" in body_s.decode("utf-8") or "--noproxy" in body_s.decode("utf-8")

            await http_request(
                "127.0.0.1", port_dyn, "DELETE", f"/api/invites/{tok_p}", headers=auth_headers
            )
        print("[PASS] v3.0 LAN (192.168.1.10) & Tailscale (100.64.1.5) direct-first .cmd & --noproxy sh_cmd")

        # 3. RELAY_TRUST_PROXY=auto on 0.0.0.0 ignores forged CF-Connecting-IP / X-Forwarded-For
        inv_guard = await create_invite("127.0.0.1", port_dyn, auth_headers, ttl_sec=60)
        tok_guard = inv_guard["invite_token"]
        st_f1, _, _ = await http_request(
            "127.0.0.1",
            port_dyn,
            "GET",
            "/s/invalidforged01",
            headers={"CF-Connecting-IP": "198.51.100.1", "X-Forwarded-For": "198.51.100.2"},
        )
        assert st_f1 == 410
        st_f2, _, _ = await http_request(
            "127.0.0.1",
            port_dyn,
            "GET",
            "/s/invalidforged02",
            headers={"CF-Connecting-IP": "198.51.100.3", "X-Forwarded-For": "198.51.100.4"},
        )
        assert st_f2 == 410
        # 3rd request uses yet another forged IP, but real peer (127.0.0.1) is now banned -> 429!
        st_f3, hdr_f3, _ = await http_request(
            "127.0.0.1",
            port_dyn,
            "GET",
            f"/s/{tok_guard}",
            headers={"CF-Connecting-IP": "198.51.100.5", "X-Forwarded-For": "198.51.100.6"},
        )
        assert st_f3 == 429, f"Expected 429 ignoring forged proxy headers on 0.0.0.0 auto, got {st_f3}"
        assert int(hdr_f3.get("retry-after", "0")) >= 1
        print("[PASS] v3.0 RELAY_TRUST_PROXY=auto on 0.0.0.0 ignores forged CF-Connecting-IP / X-Forwarded-For")
    finally:
        proc_dyn.terminate()
        try:
            proc_dyn.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc_dyn.kill()
            proc_dyn.wait()
        if proc_dyn.stdout:
            proc_dyn.stdout.close()

    # B. Explicit RELAY_TRUST_PROXY=false on 127.0.0.1 ignores forged headers
    port_nt = pick_free_port()
    env_nt = dict(
        base_env,
        RELAY_HOST="127.0.0.1",
        RELAY_PORT=str(port_nt),
        RELAY_ADMIN_TOKEN=TEST_TOKEN,
        RELAY_TRUST_PROXY="false",
        RELAY_SCAN_LIMIT="2",
        RELAY_SCAN_BAN_SEC="1.5",
    )
    proc_nt = subprocess.Popen(
        [sys.executable, str(RELAY_SCRIPT)],
        env=env_nt,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        await wait_for_health("127.0.0.1", port_nt)
        st_info2, _, body_info2 = await http_request(
            "127.0.0.1",
            port_nt,
            "GET",
            "/api/info",
            headers={**auth_headers, "Host": f"127.0.0.1:{port_nt}", "X-Forwarded-Proto": "https"},
        )
        assert st_info2 == 200
        info2 = json.loads(body_info2.decode("utf-8"))
        assert info2["trust_proxy"] is False
        assert info2["public_url"] == f"http://127.0.0.1:{port_nt}"

        st_n1, _, _ = await http_request(
            "127.0.0.1",
            port_nt,
            "GET",
            "/s/invalidnt0001",
            headers={"X-Forwarded-For": "203.0.113.11"},
        )
        assert st_n1 == 410
        st_n2, _, _ = await http_request(
            "127.0.0.1",
            port_nt,
            "GET",
            "/s/invalidnt0002",
            headers={"CF-Connecting-IP": "203.0.113.12"},
        )
        assert st_n2 == 410
        st_n3, hdr_n3, _ = await http_request(
            "127.0.0.1",
            port_nt,
            "GET",
            "/s/invalidnt0003",
            headers={"X-Forwarded-For": "203.0.113.13", "CF-Connecting-IP": "203.0.113.14"},
        )
        assert st_n3 == 429, f"Expected 429 with RELAY_TRUST_PROXY=false, got {st_n3}"
        assert int(hdr_n3.get("retry-after", "0")) >= 1
        print("[PASS] v3.0 RELAY_TRUST_PROXY=false on 127.0.0.1 ignores forged proxy headers")
    finally:
        proc_nt.terminate()
        try:
            proc_nt.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc_nt.kill()
            proc_nt.wait()
        if proc_nt.stdout:
            proc_nt.stdout.close()


def main() -> int:
    test_unit_helpers()
    test_startup_fail_fast()
    asyncio.run(run_integration_tests())
    asyncio.run(run_v3_network_modes_tests())
    print("\nALL RELAY v3.0 TESTS PASSED (100%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
