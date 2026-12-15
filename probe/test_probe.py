#!/usr/bin/env python3
"""Comprehensive v3.0 local test suite for probe/{helper.py, helper.ps1}.

Verifies:
  - Strict invite auth: invalid/missing invite -> HTTP 403 -> clean exit (no infinite loop)
  - Valid ?invite= handshake -> atomic single-use consumption -> in-memory lease_token
  - Zero-code Chinese connected banner (never prints pairing code or lease_token)
  - RFC 6455 client masking, WS ping/pong, JSON keepalive ping/pong, fragmented WS frames
  - system_info, write_file, read_file (UTF-8 + truncation + error), list_dir (dirs-first)
  - Async job engine:
      * Fast run_command -> sync status:"done" + retention in job_status
      * Slow run_command -> status:"running" after wait_sec -> job_status poll to "done"
      * Long run_command -> job_cancel kills process tree -> status:"cancelled"
      * max_duration_sec -> timed_out:true, exit_code:-1
      * Rolling tail buffer preserves end-of-output marker & respects tail_bytes
  - Network drop -> automatic reconnect via ?lease=<lease_token> (even after invite consumed)
  - Server {"type":"kick"} -> clean exit 0 without reconnecting
  - Template substitution smoke tests (piped `python -` and HTTP `irm | iex`)
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import importlib.util
import json
import os
import py_compile
import queue
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PROBE_DIR = Path(__file__).resolve().parent


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b""
    repeated = (mask * ((n // 4) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(repeated, "big")).to_bytes(n, "big")


class MockWsConnection:
    """Minimal server-side RFC 6455 connection enforcing v2.0 invite/lease auth & masking."""

    def __init__(self, conn: socket.socket, path: str, auth_mode: str, auth_token: str) -> None:
        self.conn = conn
        self.path = path
        self.auth_mode = auth_mode    # "invite" | "lease"
        self.auth_token = auth_token
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.closed = False
        self.pings_received = 0
        self.pongs_received: list[bytes] = []
        self.messages: queue.Queue[dict[str, Any]] = queue.Queue()
        self.mask_violations = 0
        self.saw_bye = False
        self._reader_thread: threading.Thread | None = None

    def start_reader(self, trailing: bytes) -> None:
        self.buf.extend(trailing)
        self.conn.settimeout(0.5)
        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._reader_thread.start()

    def _recv_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if self.closed:
                raise EOFError("closed")
            try:
                chunk = self.conn.recv(max(4096, n - len(self.buf)))
            except (socket.timeout, TimeoutError):
                continue
            if not chunk:
                raise EOFError("peer closed")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_raw_frame(self, opcode: int, payload: bytes, fin: bool = True) -> None:
        header = bytearray()
        header.append((0x80 if fin else 0x00) | (opcode & 0x0F))
        length = len(payload)
        if length < 126:
            header.append(length)
        elif length <= 0xFFFF:
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        with self.lock:
            if not self.closed:
                self.conn.sendall(bytes(header) + payload)

    def send_json(self, obj: dict[str, Any], fragmented: bool = False) -> None:
        payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        if fragmented and len(payload) > 10:
            mid = len(payload) // 2
            self.send_raw_frame(0x1, payload[:mid], fin=False)
            self.send_raw_frame(0x0, payload[mid:], fin=True)
        else:
            self.send_raw_frame(0x1, payload, fin=True)

    def send_ws_ping(self, payload: bytes) -> None:
        self.send_raw_frame(0x9, payload, fin=True)

    def _read_loop(self) -> None:
        fragments: list[bytes] = []
        frag_op: int | None = None
        try:
            while not self.closed:
                b1, b2 = self._recv_exact(2)
                fin = bool(b1 & 0x80)
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                plen = b2 & 0x7F
                if not masked:
                    self.mask_violations += 1
                if plen == 126:
                    (plen,) = struct.unpack("!H", self._recv_exact(2))
                elif plen == 127:
                    (plen,) = struct.unpack("!Q", self._recv_exact(8))
                mask = self._recv_exact(4) if masked else b""
                payload = self._recv_exact(plen) if plen > 0 else b""
                if masked and payload:
                    payload = _xor_mask(payload, mask)

                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    self.send_raw_frame(0xA, payload[:125], fin=True)
                    continue
                if opcode == 0xA:
                    self.pongs_received.append(payload)
                    continue

                if opcode in (0x1, 0x2):
                    frag_op = opcode
                    fragments = [payload]
                elif opcode == 0x0:
                    fragments.append(payload)

                if fin and frag_op == 0x1:
                    text = b"".join(fragments).decode("utf-8", errors="replace")
                    fragments.clear()
                    frag_op = None
                    msg = json.loads(text)
                    mtype = msg.get("type")
                    if mtype == "ping":
                        self.pings_received += 1
                        self.send_json({"type": "pong"})
                    elif mtype == "bye":
                        self.saw_bye = True
                        self.messages.put(msg)
                        break
                    else:
                        self.messages.put(msg)
        except Exception:
            pass
        finally:
            self.close()

    def close(self) -> None:
        self.closed = True
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.conn.close()
        except Exception:
            pass


class MockV2RelayServer:
    """Mock v2.0 relay enforcing strict ?invite= single-use and ?lease= reconnect."""

    def __init__(self, valid_invite: str, lease_token: str) -> None:
        self.valid_invite = valid_invite
        self.invite_used = False
        self.lease_token = lease_token
        self.rejected_count = 0
        self.tcp_probe_count = 0
        self._lock = threading.Lock()

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.stop_event = threading.Event()
        self.connections: queue.Queue[MockWsConnection] = queue.Queue()
        self._all_conns: list[MockWsConnection] = []
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/ws/agent"

    def _accept_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                client_sock, _ = self.sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(10.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    if not buf:
                        with self._lock:
                            self.tcp_probe_count += 1
                    conn.close()
                    return
                if not chunk:
                    if not buf:
                        with self._lock:
                            self.tcp_probe_count += 1
                    conn.close()
                    return
                buf.extend(chunk)
            end = buf.find(b"\r\n\r\n")
            raw_hdr = bytes(buf[:end]).decode("iso-8859-1")
            trailing = bytes(buf[end + 4 :])
            lines = raw_hdr.split("\r\n")
            req_parts = lines[0].split(" ")
            req_target = req_parts[1] if len(req_parts) >= 2 else "/"
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            parsed = urlsplit(req_target)
            qs = parse_qs(parsed.query)
            invite = (qs.get("invite") or [""])[0]
            lease = (qs.get("lease") or [""])[0]

            auth_mode = ""
            auth_token = ""
            authorized = False
            with self._lock:
                if invite and invite == self.valid_invite and not self.invite_used:
                    self.invite_used = True
                    auth_mode = "invite"
                    auth_token = invite
                    authorized = True
                elif lease and lease == self.lease_token and self.invite_used:
                    auth_mode = "lease"
                    auth_token = lease
                    authorized = True
                else:
                    self.rejected_count += 1

            if not authorized:
                resp = (
                    "HTTP/1.1 403 Forbidden\r\n"
                    "Content-Type: text/plain\r\n"
                    "Content-Length: 9\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "Forbidden"
                ).encode("ascii")
                conn.sendall(resp)
                conn.close()
                return

            key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "\r\n"
            ).encode("ascii")
            conn.sendall(resp)

            ws = MockWsConnection(conn, req_target, auth_mode, auth_token)
            ws.start_reader(trailing)
            self._all_conns.append(ws)
            self.connections.put(ws)
        except Exception:
            try:
                conn.close()
            except Exception:
                pass

    def wait_connection(self, timeout: float = 15.0) -> MockWsConnection:
        return self.connections.get(timeout=timeout)

    def shutdown(self) -> None:
        self.stop_event.set()
        for ws in self._all_conns:
            ws.close()
        try:
            self.sock.close()
        except Exception:
            pass
        self._thread.join(timeout=2.0)


class OutputCollector:
    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.lines: list[str] = []
        self.stderr_lines: list[str] = []
        self.lock = threading.Lock()
        self._t_out = threading.Thread(target=self._drain, args=(proc.stdout, self.lines), daemon=True)
        self._t_err = threading.Thread(target=self._drain, args=(proc.stderr, self.stderr_lines), daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _drain(self, stream: Any, target: list[str]) -> None:
        try:
            for raw in iter(stream.readline, b""):
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                with self.lock:
                    target.append(text)
        except Exception:
            pass

    def full_stdout(self) -> str:
        with self.lock:
            return "\n".join(self.lines)

    def full_stderr(self) -> str:
        with self.lock:
            return "\n".join(self.stderr_lines)

    def wait_for_stdout(self, pattern: str, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        regex = re.compile(pattern)
        while time.monotonic() < deadline:
            if regex.search(self.full_stdout()):
                return True
            time.sleep(0.05)
        return False


def invoke_task(
    ws: MockWsConnection,
    tool: str,
    args: dict[str, Any],
    timeout: float = 25.0,
    fragmented: bool = False,
) -> dict[str, Any]:
    task_id = str(uuid.uuid4())
    ws.send_json({"type": "task", "id": task_id, "tool": tool, "args": args}, fragmented=fragmented)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.1, deadline - time.monotonic())
        msg = ws.messages.get(timeout=remaining)
        if msg.get("type") == "result" and msg.get("id") == task_id:
            return msg
    raise TimeoutError(f"Timed out waiting for task {tool} ({task_id})")


def stop_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if sys.platform.startswith("win"):
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except Exception:
            pass
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def assert_no_pipeline_leaks(label: str, stdout_text: str, stderr_text: str) -> None:
    """Strictly assert ZERO PowerShell 5.1 pipeline leaks (VoidTaskResult, PSEventJob, stray bools)."""
    combined = stdout_text + "\n" + stderr_text
    for bad in ("VoidTaskResult", "System.Threading", "PSEventJob", "System.Management.Automation"):
        assert bad not in combined, (
            f"{label}: pipeline leak {bad!r} detected!\nSTDOUT:\n{stdout_text}\nSTDERR:\n{stderr_text}"
        )
    for raw_line in stdout_text.splitlines():
        s = raw_line.strip()
        assert s not in ("True", "False"), (
            f"{label}: stray boolean pipeline leak {s!r}!\nSTDOUT:\n{stdout_text}"
        )
        assert not re.fullmatch(r"\d+", s), (
            f"{label}: stray integer pipeline leak {s!r}!\nSTDOUT:\n{stdout_text}"
        )


def test_403_rejection(label: str, cmd_template: list[str]) -> None:
    server = MockV2RelayServer(valid_invite="only_valid_token", lease_token=secrets.token_hex(32))
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    cmd = [a.replace("__WS_URL__", server.ws_url).replace("__INVITE__", "wrong_invite_123") for a in cmd_template]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env)
    try:
        out, err = proc.communicate(timeout=12.0)
        rc = proc.returncode
        out_txt = out.decode("utf-8", errors="replace")
        err_txt = err.decode("utf-8", errors="replace")
        assert rc != 0, f"{label} should exit non-zero on 403! rc={rc}\nOUT:\n{out_txt}\nERR:\n{err_txt}"
        assert server.rejected_count >= 1, f"{label} never hit server 403!"
        assert "失效" in out_txt or "连接失败" in out_txt, f"{label} missing clear 403 message:\n{out_txt}"
        print(f"  [PASS] 403 invalid invite rejected cleanly (rc={rc}, rejected={server.rejected_count})")
    finally:
        stop_proc(proc)
        server.shutdown()


def run_probe_v2_suite(label: str, cmd_template: list[str]) -> None:
    print(f"\n=== Testing {label} ===", flush=True)
    test_403_rejection(label, cmd_template)

    invite_token = secrets.token_urlsafe(12)
    lease_token = secrets.token_hex(32)
    server = MockV2RelayServer(valid_invite=invite_token, lease_token=lease_token)
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    cmd = [a.replace("__WS_URL__", server.ws_url).replace("__INVITE__", invite_token) for a in cmd_template]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
    )
    collector = OutputCollector(proc)

    try:
        # 1. Initial connection via ?invite=
        try:
            ws = server.wait_connection(timeout=15.0)
        except Exception as exc:
            raise AssertionError(
                f"{label} did not connect (rc={proc.poll()}).\nSTDOUT:\n{collector.full_stdout()}\nSTDERR:\n{collector.full_stderr()}"
            ) from exc

        assert ws.auth_mode == "invite" and ws.auth_token == invite_token, f"Expected ?invite= auth, got {ws.path}"
        assert server.invite_used is True

        reg = ws.messages.get(timeout=10.0)
        assert reg.get("type") == "register", f"Expected register, got {reg}"
        for field in ("hostname", "os", "arch", "user", "cwd"):
            assert reg.get(field), f"Missing register field {field}: {reg}"

        code = "482910"
        ws.send_json({"type": "registered", "code": code, "lease_token": lease_token})
        assert collector.wait_for_stdout(r"远程协助 · 已连接", timeout=10.0), (
            f"Connected header missing!\nSTDOUT:\n{collector.full_stdout()}\nSTDERR:\n{collector.full_stderr()}"
        )
        assert collector.wait_for_stdout(r"保持窗口打开即可，结束点右上角 × 关闭", timeout=5.0), (
            f"Close hint missing!\nSTDOUT:\n{collector.full_stdout()}"
        )
        assert collector.wait_for_stdout(r"通道: TLS 加密已就绪", timeout=5.0), (
            f"Meta TLS line missing!\nSTDOUT:\n{collector.full_stdout()}"
        )
        out_so_far = collector.full_stdout()
        assert code not in out_so_far and lease_token not in out_so_far, (
            f"Probe must NEVER print pairing code or lease_token!\nSTDOUT:\n{out_so_far}"
        )
        assert "\u5de5\u7a0b\u5e08" not in out_so_far and "\u540c\u4e8b" not in out_so_far, (
            f"Probe output must NOT contain restricted role wording!\nSTDOUT:\n{out_so_far}"
        )
        print("  [PASS] ?invite= auth, register, pro banner, lease_token kept secret")

        # 2. WS ping/pong + MULTIPLE JSON keepalive pings (>= 3 over ~3.5s to catch VoidTaskResult leaks!)
        ws.send_ws_ping(b"v2-ws-ping")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and b"v2-ws-ping" not in ws.pongs_received:
            time.sleep(0.05)
        assert b"v2-ws-ping" in ws.pongs_received, f"Missing WS pong: {ws.pongs_received}"

        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline and ws.pings_received < 3:
            time.sleep(0.05)
        assert ws.pings_received >= 3, f"Expected >=3 JSON pings within 6s, got {ws.pings_received}"
        assert_no_pipeline_leaks(label, collector.full_stdout(), collector.full_stderr())
        print(f"  [PASS] WS ping/pong & >=3 JSON keepalive pings with ZERO pipeline leaks (count={ws.pings_received})")

        # 3. system_info (with is_admin!) over fragmented WS frame
        res = invoke_task(ws, "system_info", {}, fragmented=True)
        assert res["ok"] is True
        sdata = res["data"]
        for field in ("hostname", "os", "arch", "user", "cwd", "shell"):
            assert sdata.get(field), f"Missing system_info.{field}: {sdata}"
        assert isinstance(sdata.get("is_admin"), bool), f"Missing bool is_admin: {sdata}"
        assert collector.wait_for_stdout(r"权限: (管理员|标准用户)", timeout=3.0), (
            f"Missing permission role in banner!\nSTDOUT:\n{collector.full_stdout()}"
        )
        print(f"  [PASS] system_info (fragmented): os={sdata['os']} arch={sdata['arch']} is_admin={sdata['is_admin']}")

        # 3b. quick_diagnose (v2.1 + v3.0 dynamic active relay probe)
        tcp_probes_before = server.tcp_probe_count
        dres = invoke_task(ws, "quick_diagnose", {"event_count": 5}, timeout=20.0)
        assert dres["ok"] is True, f"quick_diagnose failed: {dres}"
        dd = dres["data"]
        for k in ("hostname", "os_version", "user", "is_admin", "uptime_sec", "memory", "disks", "network", "recent_errors"):
            assert k in dd, f"Missing quick_diagnose.{k}: {dd}"
        assert isinstance(dd["is_admin"], bool)
        assert dd["memory"]["total_mb"] > 0 and isinstance(dd["disks"], list) and len(dd["disks"]) >= 1
        net = dd["network"]
        for nk in ("ips", "dns", "proxy_enabled", "proxy_server", "proxy_override", "env_proxy", "internet_ok"):
            assert nk in net, f"Missing quick_diagnose.network.{nk}: {net}"
        assert isinstance(net["ips"], list) and isinstance(net["dns"], list) and isinstance(net["proxy_enabled"], bool)
        assert net["internet_ok"] is True, f"quick_diagnose should reach active relay host/port: {net}"
        # Allow brief socket close propagation on mock server thread
        probe_wait_deadline = time.monotonic() + 2.0
        while time.monotonic() < probe_wait_deadline and server.tcp_probe_count <= tcp_probes_before:
            time.sleep(0.05)
        assert server.tcp_probe_count > tcp_probes_before, (
            f"quick_diagnose did not probe active relay {server.ws_url}! "
            f"(before={tcp_probes_before}, after={server.tcp_probe_count})"
        )
        assert isinstance(dd["recent_errors"], list) and len(dd["recent_errors"]) <= 5
        print(
            f"  [PASS] quick_diagnose: mem={dd['memory']['total_mb']}MB disks={len(dd['disks'])} "
            f"proxy={net['proxy_enabled']} errors={len(dd['recent_errors'])} relay_tcp_probes={server.tcp_probe_count - tcp_probes_before}"
        )

        with tempfile.TemporaryDirectory(prefix="probe_v2_test_") as tmpdir:
            tmp_path = Path(tmpdir)

            # 4. write_file + read_file + list_dir
            nested_file = tmp_path / "sub" / "hello.txt"
            sample_text = "你好v2.0 Remote\nLine 2\n"
            expected_bytes = sample_text.encode("utf-8")

            wres = invoke_task(ws, "write_file", {"path": str(nested_file), "content": sample_text})
            assert wres["ok"] is True and wres["data"]["bytes_written"] == len(expected_bytes)
            assert nested_file.read_bytes() == expected_bytes

            rres = invoke_task(ws, "read_file", {"path": str(nested_file)})
            assert rres["ok"] is True and rres["data"]["content"] == sample_text and rres["data"]["truncated"] is False

            rres_t = invoke_task(ws, "read_file", {"path": str(nested_file), "max_bytes": 5})
            assert rres_t["ok"] is True and rres_t["data"]["truncated"] is True and rres_t["data"]["content"].startswith("你")

            list_root = tmp_path / "listing"
            (list_root / "z_dir").mkdir(parents=True)
            (list_root / "a_dir").mkdir(parents=True)
            (list_root / "b.txt").write_bytes(b"0123456789")
            (list_root / "a.txt").write_bytes(b"hello")
            lres = invoke_task(ws, "list_dir", {"path": str(list_root)})
            assert lres["ok"] is True
            assert [e["name"] for e in lres["data"]["entries"]] == ["a_dir", "z_dir", "a.txt", "b.txt"]
            print("  [PASS] write_file, read_file (UTF-8 + truncation), list_dir (dirs-first)")

            # 4b. edit_file (v2.1: BOM preservation, 0-match & multi-match safety, .bak + timestamped .bak)
            bom_file = tmp_path / "cfg_bom.ini"
            orig_bom_bytes = b"\xef\xbb\xbfalpha=1\nbeta=2\nalpha=1\n"
            bom_file.write_bytes(orig_bom_bytes)

            # 0 matches -> error, untouched, no .bak
            e0 = invoke_task(ws, "edit_file", {"path": str(bom_file), "old_text": "NONEXISTENT", "new_text": "X"})
            assert e0["ok"] is False and bom_file.read_bytes() == orig_bom_bytes
            assert not (tmp_path / "cfg_bom.ini.bak").exists()

            # >1 matches with replace_all=false -> error, untouched, no .bak
            em = invoke_task(ws, "edit_file", {"path": str(bom_file), "old_text": "alpha=1", "new_text": "alpha=9"})
            assert em["ok"] is False and bom_file.read_bytes() == orig_bom_bytes
            assert not (tmp_path / "cfg_bom.ini.bak").exists()

            # Unique match with backup=true -> replaces 1, preserves BOM, writes .bak
            e1 = invoke_task(ws, "edit_file", {"path": str(bom_file), "old_text": "beta=2", "new_text": "beta=中文99"})
            assert e1["ok"] is True, f"edit_file unique failed: {e1}"
            assert e1["data"]["replacements"] == 1
            bak1 = Path(e1["data"]["backup_path"])
            assert bak1.name == "cfg_bom.ini.bak" and bak1.read_bytes() == orig_bom_bytes
            after1 = bom_file.read_bytes()
            assert after1.startswith(b"\xef\xbb\xbf") and "beta=中文99".encode("utf-8") in after1

            # Second edit with replace_all=true -> writes timestamped .bak.* without clobbering original .bak!
            e2 = invoke_task(
                ws,
                "edit_file",
                {"path": str(bom_file), "old_text": "alpha=1", "new_text": "alpha=2", "replace_all": True, "backup": True},
            )
            assert e2["ok"] is True and e2["data"]["replacements"] == 2
            bak2 = Path(e2["data"]["backup_path"])
            assert bak2 != bak1 and bak2.name.startswith("cfg_bom.ini.bak.") and bak2.read_bytes() == after1
            assert bak1.read_bytes() == orig_bom_bytes  # Original .bak untouched!

            # Edit with backup=false -> backup_path is None
            e3 = invoke_task(
                ws,
                "edit_file",
                {"path": str(bom_file), "old_text": "beta=中文99", "new_text": "beta=3", "backup": False},
            )
            assert e3["ok"] is True and e3["data"]["backup_path"] is None
            print("  [PASS] edit_file (BOM preserved, 0/multi-match guard, .bak + timestamped .bak)")

            # 4c. Chunked binary file transfer: 2.5 MiB random binary upload + download + SHA-256 verification
            bin_data = os.urandom(2 * 1024 * 1024 + 512 * 1024 + 123)  # 2.5 MiB + 123B
            bin_sha = hashlib.sha256(bin_data).hexdigest()
            bin_target = tmp_path / "xfer" / "payload_2_5mb.bin"
            chunk_sz = 1024 * 1024
            offset = 0
            while offset < len(bin_data):
                piece = bin_data[offset : offset + chunk_sz]
                is_final = (offset + len(piece)) >= len(bin_data)
                wargs: dict[str, Any] = {
                    "path": str(bin_target),
                    "offset": offset,
                    "data_b64": base64.b64encode(piece).decode("ascii"),
                    "truncate": (offset == 0),
                    "final": is_final,
                }
                if is_final:
                    wargs["expected_sha256"] = bin_sha
                wcr = invoke_task(ws, "file_write_chunk", wargs, timeout=30.0)
                assert wcr["ok"] is True, f"file_write_chunk failed at offset {offset}: {wcr}"
                assert wcr["data"]["bytes_written"] == len(piece)
                if is_final:
                    assert wcr["data"]["sha256"] == bin_sha and wcr["data"]["size"] == len(bin_data)
                offset += len(piece)
            assert bin_target.read_bytes() == bin_data

            # Wrong SHA-256 -> fails cleanly
            bad_sha_res = invoke_task(
                ws,
                "file_write_chunk",
                {
                    "path": str(tmp_path / "xfer" / "bad_sha.bin"),
                    "offset": 0,
                    "data_b64": base64.b64encode(b"abc").decode("ascii"),
                    "truncate": True,
                    "final": True,
                    "expected_sha256": "0" * 64,
                },
            )
            assert bad_sha_res["ok"] is False and "SHA-256" in bad_sha_res.get("error", "")

            # Over 20 MiB -> rejected cleanly
            over_res = invoke_task(
                ws,
                "file_write_chunk",
                {
                    "path": str(tmp_path / "xfer" / "too_big.bin"),
                    "offset": 20 * 1024 * 1024,
                    "data_b64": base64.b64encode(b"X").decode("ascii"),
                },
            )
            assert over_res["ok"] is False

            # Download the 2.5 MiB binary file back in 1 MiB chunks
            downloaded = bytearray()
            dl_offset = 0
            dl_sha = ""
            while True:
                rcr = invoke_task(
                    ws,
                    "file_read_chunk",
                    {"path": str(bin_target), "offset": dl_offset, "length": chunk_sz},
                    timeout=30.0,
                )
                assert rcr["ok"] is True, f"file_read_chunk failed at {dl_offset}: {rcr}"
                rd = rcr["data"]
                raw_chunk = base64.b64decode(rd["data_b64"]) if rd["data_b64"] else b""
                assert len(raw_chunk) == rd["bytes_read"] and rd["total_size"] == len(bin_data)
                downloaded.extend(raw_chunk)
                dl_offset += len(raw_chunk)
                if rd["eof"]:
                    dl_sha = rd["sha256"]
                    break
            assert bytes(downloaded) == bin_data and dl_sha == bin_sha
            print(f"  [PASS] chunked binary transfer 2.5 MiB upload + download + SHA-256 ({bin_sha[:12]}...)")

            # 5a. Fast run_command -> sync status:"done" + retained in job_status
            cres = invoke_task(
                ws,
                "run_command",
                {
                    "command": 'Write-Output "你好 FAST_V2_OK"; [Console]::Error.WriteLine("ERR_V2"); exit 7',
                    "cwd": str(list_root),
                    "wait_sec": 10,
                },
            )
            assert cres["ok"] is True, f"fast run_command failed: {cres}"
            cd = cres["data"]
            assert cd["status"] == "done" and cd["exit_code"] == 7 and cd["timed_out"] is False
            assert cd.get("job_id") and isinstance(cd.get("elapsed_sec"), (int, float))
            assert "你好 FAST_V2_OK" in cd["stdout"] and "ERR_V2" in cd["stderr"]

            js_done = invoke_task(ws, "job_status", {"job_id": cd["job_id"]})
            assert js_done["ok"] is True and js_done["data"]["status"] == "done" and js_done["data"]["exit_code"] == 7
            print(f"  [PASS] fast run_command -> sync done (exit_code=7, job_id={cd['job_id'][:8]}) + job_status retention")

            # 5b. Slow run_command -> promotes to status:"running" after wait_sec -> poll job_status to "done"
            t0 = time.monotonic()
            slow_cmd = 'Write-Output "STEP1_STARTED"; Start-Sleep -Seconds 3; Write-Output "STEP2_FINISHED"'
            sres = invoke_task(ws, "run_command", {"command": slow_cmd, "wait_sec": 1})
            dt_promote = time.monotonic() - t0
            assert sres["ok"] is True, f"slow run_command failed: {sres}"
            sd = sres["data"]
            assert sd["status"] == "running", f"Expected running after wait_sec=1, got {sd}"
            assert dt_promote < 4.5, f"Promotion to async took too long: {dt_promote:.2f}s"
            slow_job_id = sd["job_id"]

            # Poll job_status until done
            poll_deadline = time.monotonic() + 15.0
            final_snap: dict[str, Any] | None = None
            while time.monotonic() < poll_deadline:
                st = invoke_task(ws, "job_status", {"job_id": slow_job_id})
                assert st["ok"] is True, f"job_status failed: {st}"
                if st["data"]["status"] == "done":
                    final_snap = st["data"]
                    break
                time.sleep(0.4)
            assert final_snap is not None, "Slow job did not finish in time"
            assert final_snap["exit_code"] == 0 and final_snap["timed_out"] is False
            assert "STEP1_STARTED" in final_snap["stdout_tail"] and "STEP2_FINISHED" in final_snap["stdout_tail"], (
                f"Unexpected final_snap: {final_snap}"
            )
            print(f"  [PASS] slow run_command -> async running ({dt_promote:.2f}s) -> job_status done")

            # 5c. Long run_command + job_cancel (kills process tree cleanly)
            lcmd = invoke_task(ws, "run_command", {"command": "Start-Sleep -Seconds 60", "wait_sec": 1})
            assert lcmd["ok"] is True and lcmd["data"]["status"] == "running"
            cancel_job_id = lcmd["data"]["job_id"]

            cancel_res = invoke_task(ws, "job_cancel", {"job_id": cancel_job_id})
            assert cancel_res["ok"] is True, f"job_cancel failed: {cancel_res}"
            assert cancel_res["data"]["cancelled"] is True and cancel_res["data"]["status"] == "cancelled"

            st_after = invoke_task(ws, "job_status", {"job_id": cancel_job_id})
            assert st_after["ok"] is True and st_after["data"]["status"] == "cancelled"
            print(f"  [PASS] job_cancel killed running command ({cancel_job_id[:8]}) -> status=cancelled")

            # 5d. max_duration_sec enforcement (5s minimum -> timed_out=True)
            t_to = time.monotonic()
            to_res = invoke_task(
                ws,
                "run_command",
                {"command": "Start-Sleep -Seconds 30", "wait_sec": 10, "max_duration_sec": 5},
                timeout=20.0,
            )
            dt_to = time.monotonic() - t_to
            assert to_res["ok"] is True and to_res["data"]["status"] == "done"
            assert to_res["data"]["timed_out"] is True and to_res["data"]["exit_code"] == -1
            assert 4.0 <= dt_to <= 11.0, f"Unexpected max_duration_sec elapsed: {dt_to:.2f}s"
            print(f"  [PASS] max_duration_sec=5 timeout enforced ({dt_to:.2f}s, timed_out=True)")

            # 5e. Rolling tail buffer preserves END marker + tail_bytes slice
            tail_cmd = "Write-Output ('X' * 300000); Write-Output 'TAIL_END_MARKER_999'"
            tres = invoke_task(ws, "run_command", {"command": tail_cmd, "wait_sec": 15})
            assert tres["ok"] is True and tres["data"]["status"] == "done"
            assert "TAIL_END_MARKER_999" in tres["data"]["stdout"], "Rolling tail lost end marker!"
            assert len(tres["data"]["stdout"].encode("utf-8")) <= 262144
            t_small = invoke_task(ws, "job_status", {"job_id": tres["data"]["job_id"], "tail_bytes": 64})
            assert t_small["ok"] is True
            assert "TAIL_END_MARKER_999" in t_small["data"]["stdout_tail"]
            assert len(t_small["data"]["stdout_tail"].encode("utf-8")) <= 64
            print("  [PASS] rolling 512KB tail buffer & tail_bytes=64 slice")

        assert ws.mask_violations == 0

        # 6. Unexpected disconnect -> auto-reconnect via ?lease=<lease_token> (invite is already consumed!)
        ws.close()
        ws2 = server.wait_connection(timeout=15.0)
        assert ws2.auth_mode == "lease" and ws2.auth_token == lease_token, (
            f"Expected reconnect via ?lease={lease_token[:8]}..., got mode={ws2.auth_mode} path={ws2.path}"
        )
        reg2 = ws2.messages.get(timeout=10.0)
        assert reg2.get("type") == "register"
        ws2.send_json({"type": "registered", "code": code, "lease_token": lease_token, "resumed": True})
        assert collector.wait_for_stdout(r"\[LIVE\] 加密通道已恢复", timeout=10.0), (
            f"Expected resumed [LIVE] log line!\nSTDOUT:\n{collector.full_stdout()}"
        )
        res2 = invoke_task(ws2, "system_info", {})
        assert res2["ok"] is True and res2["data"]["hostname"]
        assert ws2.mask_violations == 0
        print("  [PASS] unexpected drop -> ?lease= auto-reconnect succeeded (invite already consumed)")

        # 7. Server {"type":"kick"} -> clean exit 0 without reconnecting
        ws2.send_json({"type": "kick", "reason": "engineer_closed"})
        rc = proc.wait(timeout=10.0)
        assert rc == 0, f"Expected exit code 0 after kick, got {rc}\nSTDOUT:\n{collector.full_stdout()}\nSTDERR:\n{collector.full_stderr()}"
        assert collector.wait_for_stdout(r"远程协助已结束，按任意键关闭此窗口", timeout=2.0), (
            f"Missing kick end prompt!\nSTDOUT:\n{collector.full_stdout()}"
        )

        # Verify pro colored tag stream & ZERO pipeline leaks!
        final_out = collector.full_stdout()
        final_err = collector.full_stderr()
        assert_no_pipeline_leaks(label, final_out, final_err)
        for expected_tag in (
            "[INFO] 读取系统环境信息",
            "[DIAG] 执行系统环境体检",
            "[UP] ",
            "[DOWN] ",
            "[EDIT] ",
            "[READ] ",
            "[LIST] ",
            "[EXEC] ",
            "[EXIT 7] ",
            "[BG] 转入后台继续执行...",
            "[DONE] ",
            "[STOP] 已终止后台任务",
            "[SYNC] 网络波动，正在自动重连...",
            "[LIVE] 加密通道已恢复",
        ):
            assert expected_tag in final_out, f"Missing expected pro tag {expected_tag!r} in stdout:\n{final_out}"

        # Confirm [UP] and [DOWN] printed ONCE for the 3-chunk 2.5 MiB transfer (no per-chunk spam!)
        up_payload_lines = [ln for ln in final_out.splitlines() if "[UP] " in ln and "payload_2_5mb.bin" in ln]
        down_payload_lines = [ln for ln in final_out.splitlines() if "[DOWN] " in ln and "payload_2_5mb.bin" in ln]
        assert len(up_payload_lines) == 1, f"Expected exactly 1 [UP] log line, got: {up_payload_lines}"
        assert len(down_payload_lines) == 1, f"Expected exactly 1 [DOWN] log line, got: {down_payload_lines}"

        # Verify long command preview is cleanly truncated to <= 68 chars with "..."
        exec_lines = [ln for ln in final_out.splitlines() if "[EXEC] " in ln]
        assert exec_lines, f"No [EXEC] lines found:\n{final_out}"
        for ln in exec_lines:
            payload_part = ln.split("[EXEC] ", 1)[1]
            assert len(payload_part) <= 68, f"[EXEC] line exceeded 68 chars ({len(payload_part)}): {payload_part!r}"
        assert any(ln.endswith("...") for ln in exec_lines), f"Expected truncated long command ending with '...': {exec_lines}"
        assert "\u5de5\u7a0b\u5e08" not in final_out and "\u540c\u4e8b" not in final_out
        print("  [PASS] server kick -> clean exit 0, pro [EXEC]/[DONE]/[BG]/[STOP] format & ZERO pipeline leaks")

    finally:
        stop_proc(proc)
        server.shutdown()


def test_template_piped_execution() -> None:
    print("\n=== Testing template substitution (irm | iex & python -) ===", flush=True)
    ps1_text = (PROBE_DIR / "helper.ps1").read_text(encoding="utf-8-sig")
    py_text = (PROBE_DIR / "helper.py").read_text(encoding="utf-8")

    # 1. Test substituted helper.py piped into `python -` (simulating `curl /sh/<tok> | python3 -`)
    inv_py = secrets.token_urlsafe(12)
    lease_py = secrets.token_hex(32)
    srv_py = MockV2RelayServer(valid_invite=inv_py, lease_token=lease_py)
    try:
        rendered_py = py_text.replace("__RELAY_WS_URL__", srv_py.ws_url).replace("__INVITE_TOKEN__", inv_py)
        assert "__RELAY_WS_URL__" not in rendered_py and "__INVITE_TOKEN__" not in rendered_py
        proc = subprocess.Popen(
            [sys.executable, "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None
        proc.stdin.write(rendered_py.encode("utf-8"))
        proc.stdin.close()
        ws = srv_py.wait_connection(timeout=15.0)
        assert ws.auth_mode == "invite" and ws.auth_token == inv_py
        reg = ws.messages.get(timeout=10.0)
        assert reg.get("type") == "register"
        ws.send_json({"type": "registered", "code": "111222", "lease_token": lease_py})
        info = invoke_task(ws, "system_info", {})
        assert info["ok"] is True
        ws.send_json({"type": "kick", "reason": "test_done"})
        assert proc.wait(timeout=10.0) == 0
        print("  [PASS] helper.py template substitution via `python -` stdin pipe")
    finally:
        srv_py.shutdown()

    # 2. Test substituted helper.ps1 served over HTTP without BOM and run via `irm ... | iex`
    inv_ps = secrets.token_urlsafe(12)
    lease_ps = secrets.token_hex(32)
    srv_ps = MockV2RelayServer(valid_invite=inv_ps, lease_token=lease_ps)
    rendered_ps = ps1_text.replace("__RELAY_WS_URL__", srv_ps.ws_url).replace("__INVITE_TOKEN__", inv_ps)
    assert "__RELAY_WS_URL__" not in rendered_ps and "__INVITE_TOKEN__" not in rendered_ps
    ps_body = rendered_ps.encode("utf-8")  # No BOM over HTTP (same as relay GET /go/{token})

    class GoHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(ps_body)))
            self.end_headers()
            self.wfile.write(ps_body)

        def log_message(self, *_args: Any) -> None:
            pass

    http_srv = http.server.HTTPServer(("127.0.0.1", 0), GoHandler)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    try:
        env = os.environ.copy()
        env["REMOTE_ASSIST_NO_PAUSE"] = "1"
        env["RELAY_PING_INTERVAL"] = "1"
        proc = subprocess.Popen(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                f"irm 'http://127.0.0.1:{http_port}/go/{inv_ps}' | iex",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        ws = srv_ps.wait_connection(timeout=15.0)
        assert ws.auth_mode == "invite" and ws.auth_token == inv_ps
        reg = ws.messages.get(timeout=10.0)
        assert reg.get("type") == "register"
        ws.send_json({"type": "registered", "code": "333444", "lease_token": lease_ps})
        # Let >= 3 live pings fire under `irm | iex` to verify ZERO VoidTaskResult leaks!
        deadline = time.monotonic() + 5.5
        while time.monotonic() < deadline and ws.pings_received < 3:
            time.sleep(0.05)
        assert ws.pings_received >= 3, f"Expected >=3 pings under irm|iex, got {ws.pings_received}"
        info = invoke_task(ws, "system_info", {})
        assert info["ok"] is True
        cmd_res = invoke_task(ws, "run_command", {"command": "echo PRO_CONSOLE_IEX_OK", "wait_sec": 10})
        assert cmd_res["ok"] is True and cmd_res["data"]["status"] == "done" and "PRO_CONSOLE_IEX_OK" in cmd_res["data"]["stdout"]
        ws.send_json({"type": "kick", "reason": "test_done"})
        out, err = proc.communicate(timeout=10.0)
        out_txt = out.decode("utf-8", "replace")
        err_txt = err.decode("utf-8", "replace")
        assert proc.returncode == 0, f"irm|iex rc={proc.returncode}\nOUT:\n{out_txt}\nERR:\n{err_txt}"
        assert err_txt.strip() == "", f"Unexpected stderr on irm|iex: {err_txt!r}"
        assert_no_pipeline_leaks("helper.ps1 irm|iex", out_txt, err_txt)
        assert "[INFO] 读取系统环境信息" in out_txt
        assert "[EXEC] echo PRO_CONSOLE_IEX_OK" in out_txt
        assert "[DONE] (" in out_txt
        assert "远程协助已结束，按任意键关闭此窗口..." in out_txt
        print(f"  [PASS] helper.ps1 template substitution via `irm ... | iex` ({ws.pings_received} pings, ZERO VoidTaskResult/stderr!)")
    finally:
        http_srv.shutdown()
        srv_ps.shutdown()


def test_static_hygiene_and_encoding() -> None:
    print("\n=== Testing static hygiene, encoding & syntax invariants (v3.0) ===", flush=True)
    py_path = PROBE_DIR / "helper.py"
    ps1_path = PROBE_DIR / "helper.ps1"
    assert py_path.is_file(), f"Missing {py_path}"
    assert ps1_path.is_file(), f"Missing {ps1_path}"

    ps1_raw = ps1_path.read_bytes()
    assert ps1_raw.startswith(b"\xef\xbb\xbf"), "helper.ps1 must have UTF-8 BOM on disk!"
    assert b"\r\n" in ps1_raw, "helper.ps1 must use CRLF line endings!"
    assert b"\n" not in ps1_raw.replace(b"\r\n", b""), "helper.ps1 contains bare LF line endings!"

    py_raw = py_path.read_bytes()
    assert not py_raw.startswith(b"\xef\xbb\xbf"), "helper.py must NOT have UTF-8 BOM!"
    assert b"\r\n" not in py_raw, "helper.py must use LF line endings (no CRLF)!"
    py_compile.compile(str(py_path), doraise=True)

    ps1_src = ps1_path.read_text(encoding="utf-8-sig")
    py_src = py_path.read_text(encoding="utf-8")

    assert "System.Windows.Forms" not in ps1_src, "helper.ps1 must NOT reference System.Windows.Forms!"
    assert "System.Drawing" not in ps1_src, "helper.ps1 must NOT reference System.Drawing!"
    assert ps1_src.count("__RELAY_WS_URL__") == 1 and ps1_src.count("__INVITE_TOKEN__") == 1
    assert py_src.count("__RELAY_WS_URL__") == 1 and py_src.count("__INVITE_TOKEN__") == 1

    # Zero personal/legacy traces (patterns assembled dynamically to keep test file clean too)
    forbidden = [
        "370" + "666",
        "mali" + "bu",
        "179." + "255.108.252",
        "D:\\" + "Remote",
        "ever" + "au25",
        "\u5de5\u7a0b\u5e08",
        "\u540c\u4e8b",
    ]
    for fname, text in (("helper.ps1", ps1_src), ("helper.py", py_src)):
        low = text.lower()
        for pat in forbidden:
            assert pat.lower() not in low, f"Forbidden trace {pat!r} found in {fname}!"

    # Verify helper.ps1 parses cleanly with PowerShell AST parser
    parse_cmd = (
        f"$t=$null; $e=$null; "
        f"$null=[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$t, [ref]$e); "
        f"if ($e.Count -gt 0) {{ $e | ForEach-Object {{ Write-Error $_.ToString() }}; exit 1 }}; "
        f"Write-Output 'AST_OK'"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", parse_cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert res.returncode == 0 and "AST_OK" in res.stdout, f"helper.ps1 AST parse failed: {res.stdout}\n{res.stderr}"
    print("  [PASS] 0 personal traces, UTF-8 BOM+CRLF & AST parse (helper.ps1), UTF-8 LF & py_compile (helper.py)")


def test_missing_ws_url_fails_fast() -> None:
    print("\n=== Testing missing/invalid WS URL fail-fast (v3.0) ===", flush=True)
    py_path = PROBE_DIR / "helper.py"
    ps1_path = PROBE_DIR / "helper.ps1"

    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("RELAY_WS_URL", "RELAY_INVITE_TOKEN", "RELAY_PING_INTERVAL")
    }
    clean_env["PYTHONUTF8"] = "1"

    # helper.py: missing URL -> rc=2 + clear Chinese error
    r_py = subprocess.run(
        [sys.executable, str(py_path), "--no-pause"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    assert r_py.returncode != 0, f"helper.py should fail fast without URL: rc={r_py.returncode}"
    assert "未指定中转服务器地址" in (r_py.stdout + r_py.stderr), f"Missing clear error: {r_py.stdout!r} {r_py.stderr!r}"

    # helper.py: invalid scheme -> rc=2 + clear Chinese error
    r_py_bad = subprocess.run(
        [sys.executable, str(py_path), "--url", "http://assist.example.test", "--no-pause"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    assert r_py_bad.returncode != 0
    assert "格式无效" in (r_py_bad.stdout + r_py_bad.stderr)

    # helper.py: --help still exits 0 without URL
    r_py_help = subprocess.run(
        [sys.executable, str(py_path), "--help"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    assert r_py_help.returncode == 0

    # helper.ps1: missing URL -> rc=2 + clear Chinese error + zero pipeline leaks
    r_ps = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_path), "-NoPause"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r_ps.returncode != 0, f"helper.ps1 should fail fast without URL: rc={r_ps.returncode}"
    assert "未指定中转服务器地址" in (r_ps.stdout + r_ps.stderr), f"Missing clear error: {r_ps.stdout!r} {r_ps.stderr!r}"
    assert_no_pipeline_leaks("helper.ps1 missing url", r_ps.stdout, r_ps.stderr)

    # helper.ps1: invalid scheme -> rc=2 + clear Chinese error
    r_ps_bad = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps1_path),
            "-NoPause",
            "-Url",
            "http://assist.example.test",
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r_ps_bad.returncode != 0
    assert "格式无效" in (r_ps_bad.stdout + r_ps_bad.stderr)

    # helper.ps1: -Help still exits 0 without URL
    r_ps_help = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_path), "-Help"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r_ps_help.returncode == 0 and "-Url" in r_ps_help.stdout
    print("  [PASS] missing/invalid WS URL fails fast with clear Chinese error (helper.py & helper.ps1; --help/-Help ok)")


def test_quick_diagnose_dynamic_relay_targets() -> None:
    print("\n=== Testing quick_diagnose dynamic relay connectivity targets (v3.0) ===", flush=True)
    py_path = PROBE_DIR / "helper.py"
    ps1_path = PROBE_DIR / "helper.ps1"

    # 1. helper.py get_connectivity_probe_targets
    spec = importlib.util.spec_from_file_location("helper_probe_mod", str(py_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.get_connectivity_probe_targets("wss://assist.example.test/ws/agent") == [
        ("assist.example.test", 443),
        ("223.5.5.5", 53),
        ("1.1.1.1", 53),
    ]
    assert mod.get_connectivity_probe_targets("ws://192.168.1.10:19443/ws/agent") == [
        ("192.168.1.10", 19443),
        ("223.5.5.5", 53),
        ("1.1.1.1", 53),
    ]
    assert mod.get_connectivity_probe_targets("ws://100.64.1.5/ws/agent") == [
        ("100.64.1.5", 80),
        ("223.5.5.5", 53),
        ("1.1.1.1", 53),
    ]

    # 2. helper.ps1 Get-ConnectivityProbeTargets
    ps_script = (
        f"$t=$null; $e=$null; "
        f"$ast=[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$t, [ref]$e); "
        f"$fn=$ast.Find({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-ConnectivityProbeTargets' }}, $true); "
        f"Invoke-Expression $fn.Extent.Text; "
        f"$out = [ordered]@{{ "
        f"  wss = @(Get-ConnectivityProbeTargets -RelayUrl 'wss://assist.example.test/ws/agent'); "
        f"  lan = @(Get-ConnectivityProbeTargets -RelayUrl 'ws://192.168.1.10:19443/ws/agent'); "
        f"  ts  = @(Get-ConnectivityProbeTargets -RelayUrl 'ws://100.64.1.5/ws/agent'); "
        f"}}; "
        f"$out | ConvertTo-Json -Depth 5 -Compress"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert res.returncode == 0, f"Get-ConnectivityProbeTargets failed: {res.stdout}\n{res.stderr}"
    parsed = json.loads(res.stdout.strip())
    assert [(x["Host"], x["Port"]) for x in parsed["wss"]] == [
        ("assist.example.test", 443),
        ("223.5.5.5", 53),
        ("1.1.1.1", 53),
    ]
    assert [(x["Host"], x["Port"]) for x in parsed["lan"]] == [
        ("192.168.1.10", 19443),
        ("223.5.5.5", 53),
        ("1.1.1.1", 53),
    ]
    assert [(x["Host"], x["Port"]) for x in parsed["ts"]] == [
        ("100.64.1.5", 80),
        ("223.5.5.5", 53),
        ("1.1.1.1", 53),
    ]
    print("  [PASS] quick_diagnose dynamic relay host/port + 223.5.5.5:53 + 1.1.1.1:53 (helper.py & helper.ps1)")


def test_ps1_private_host_direct_bypass() -> None:
    print("\n=== Testing helper.ps1 Test-IsPrivateHost & private-host direct bypass (v3.0) ===", flush=True)
    ps1_path = PROBE_DIR / "helper.ps1"

    cases = {
        "localhost": True,
        "mybox.local": True,
        "router.lan": True,
        "127.0.0.1": True,
        "::1": True,
        "10.0.0.5": True,
        "192.168.1.10": True,
        "172.16.0.1": True,
        "172.31.255.254": True,
        "100.64.0.1": True,
        "100.64.1.5": True,
        "100.127.255.254": True,
        "ws://192.168.1.10:19443/ws/agent": True,
        "ws://100.64.1.5:19443/ws/agent": True,
        "ws://localhost:19443/ws/agent": True,
        "assist.example.test": False,
        "wss://assist.example.test/ws/agent": False,
        "203.0.113.10": False,
        "ws://203.0.113.10:19443/ws/agent": False,
        "172.15.255.255": False,
        "172.32.0.1": False,
        "100.63.255.255": False,
        "100.128.0.1": False,
        "192.169.1.1": False,
    }
    cases_json = json.dumps(list(cases.keys()))
    ps_check = (
        f"$t=$null; $e=$null; "
        f"$ast=[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$t, [ref]$e); "
        f"$fn=$ast.Find({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-IsPrivateHost' }}, $true); "
        f"Invoke-Expression $fn.Extent.Text; "
        f"$inputs = '{cases_json}' | ConvertFrom-Json; "
        f"$res = [ordered]@{{}}; "
        f"foreach ($k in $inputs) {{ $res[$k] = [bool](Test-IsPrivateHost $k) }}; "
        f"$res | ConvertTo-Json -Compress"
    )
    r_unit = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_check],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r_unit.returncode == 0, f"Test-IsPrivateHost failed: {r_unit.stdout}\n{r_unit.stderr}"
    got = json.loads(r_unit.stdout.strip())
    for host_val, expected in cases.items():
        assert got[host_val] is expected, f"Test-IsPrivateHost({host_val!r}) = {got[host_val]!r}, expected {expected!r}"

    # End-to-end runtime test: poison DefaultWebProxy with a dead proxy, then run helper.ps1 against ws://127.0.0.1:<port>
    # Because Test-IsPrivateHost initializes DirectBypassProxy=$true, the VERY FIRST connect sets Proxy=$null
    # and succeeds immediately without triggering the fallback retry log ("检测到异常系统代理，已自动直连").
    inv = secrets.token_urlsafe(12)
    lease = secrets.token_hex(32)
    srv = MockV2RelayServer(valid_invite=inv, lease_token=lease)
    try:
        env = os.environ.copy()
        env["REMOTE_ASSIST_NO_PAUSE"] = "1"
        env["RELAY_PING_INTERVAL"] = "1"
        runner_cmd = (
            "[System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy('http://127.0.0.1:1'); "
            f"& '{ps1_path}' -NoPause -Url '{srv.ws_url}' -Invite '{inv}' -PingInterval 1"
        )
        t0 = time.monotonic()
        proc = subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", runner_cmd],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            ws = srv.wait_connection(timeout=10.0)
            elapsed_conn = time.monotonic() - t0
            reg = ws.messages.get(timeout=5.0)
            assert reg.get("type") == "register"
            ws.send_json({"type": "registered", "code": "555666", "lease_token": lease})
            info = invoke_task(ws, "system_info", {})
            assert info["ok"] is True
            ws.send_json({"type": "kick", "reason": "test_done"})
            out, err = proc.communicate(timeout=10.0)
            out_txt = out.decode("utf-8", "replace")
            err_txt = err.decode("utf-8", "replace")
            assert proc.returncode == 0, f"private direct bypass rc={proc.returncode}\nOUT:\n{out_txt}\nERR:\n{err_txt}"
            assert "检测到异常系统代理" not in out_txt, (
                f"Private host should bypass proxy on FIRST attempt without fallback retry!\nOUT:\n{out_txt}"
            )
            assert_no_pipeline_leaks("helper.ps1 private direct bypass", out_txt, err_txt)
            print(
                f"  [PASS] Test-IsPrivateHost ({len(cases)} cases) + direct-first proxy bypass on private WS ({elapsed_conn:.2f}s)"
            )
        finally:
            stop_proc(proc)
    finally:
        srv.shutdown()


def main() -> int:
    py_path = PROBE_DIR / "helper.py"
    ps1_path = PROBE_DIR / "helper.ps1"

    test_static_hygiene_and_encoding()
    test_missing_ws_url_fails_fast()
    test_quick_diagnose_dynamic_relay_targets()
    test_ps1_private_host_direct_bypass()

    run_probe_v2_suite(
        label="helper.py (v3.0)",
        cmd_template=[
            sys.executable,
            str(py_path),
            "--url",
            "__WS_URL__",
            "--invite",
            "__INVITE__",
            "--ping-interval",
            "1",
            "--no-pause",
        ],
    )

    run_probe_v2_suite(
        label="helper.ps1 -NoPause (v3.0)",
        cmd_template=[
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps1_path),
            "-NoPause",
            "-Url",
            "__WS_URL__",
            "-Invite",
            "__INVITE__",
            "-PingInterval",
            "1",
        ],
    )

    # Verify -NoGui compatibility alias still works cleanly on -Help / 403
    test_403_rejection(
        "helper.ps1 -NoGui compat alias",
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps1_path),
            "-NoGui",
            "-Url",
            "__WS_URL__",
            "-Invite",
            "__INVITE__",
        ],
    )

    test_template_piped_execution()

    print("\nALL v3.0 SINGLE-CONSOLE PROBE TESTS PASSED (37/37: hygiene, fail-fast, dynamic diagnose, private bypass, helper.py, helper.ps1, irm|iex, python -)!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
