#!/usr/bin/env python3
"""Portable zero-dependency remote-assistance probe v3.0 (Python 3 stdlib only).

Connects outbound over WS/WSS (RFC 6455 + optional TLS SNI) to the relay server using a
one-time invite token, switches to an unlimited-duration in-memory lease token
for seamless auto-reconnect across network blips, and executes diagnostic tools
plus async long-running commands transparently.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import getpass
import hashlib
import json
import os
import platform
import queue
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid
from typing import Any
from urllib.parse import quote, urlsplit

# Single-occurrence template placeholders substituted by relay GET /sh/{token}.
EMBEDDED_RELAY_WS_URL = "__RELAY_WS_URL__"
EMBEDDED_INVITE_TOKEN = "__INVITE_TOKEN__"

DEFAULT_WS_URL = ""
DEFAULT_PING_INTERVAL = 25.0
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_ACTIVE_WS_URL = ""

MAX_FRAME_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap for inbound WS messages
MAX_JOB_BUFFER_BYTES = 512 * 1024  # 512 KiB rolling tail buffer per stream
DEFAULT_TAIL_BYTES = 65536         # 64 KiB default tail returned to relay
MAX_TAIL_BYTES = 262144            # 256 KiB max tail returned to relay
DONE_OUTPUT_CAP_BYTES = 262144     # 256 KiB per stream on sync completion
DEFAULT_READ_BYTES = 131072        # 128 KiB
MAX_READ_BYTES = 524288            # 512 KiB
MAX_TRANSFER_BYTES = 20 * 1024 * 1024  # 20 MiB max chunked transfer
MAX_CHUNK_BYTES = 1024 * 1024          # 1 MiB max raw chunk (~1.33 MiB base64 < 2 MiB WS frame)
MAX_LIST_DIR_ENTRIES = 500

DEFAULT_WAIT_SEC = 25.0
MIN_WAIT_SEC = 1.0
MAX_WAIT_SEC = 55.0
DEFAULT_MAX_DURATION_SEC = 1800.0
MIN_MAX_DURATION_SEC = 5.0
MAX_MAX_DURATION_SEC = 7200.0
FINISHED_JOB_TTL_SEC = 600.0       # Retain completed jobs for 10 minutes

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

_PRINT_LOCK = threading.Lock()
_USE_ANSI = False

ANSI_RESET = "\033[0m"
ANSI_COLORS = {
    "DarkGray": "\033[90m",
    "DarkCyan": "\033[36m",
    "Cyan": "\033[96m",
    "Green": "\033[92m",
    "Yellow": "\033[93m",
    "White": "\033[97m",
    "Gray": "\033[37m",
    "Red": "\033[91m",
}


def _resolve_placeholder(val: str) -> str:
    s = val.strip()
    if len(s) >= 4 and s.startswith("__") and s.endswith("__"):
        return ""
    return s


def configure_console() -> None:
    """Configure UTF-8 output and ANSI colors cleanly across platforms."""
    global _USE_ANSI
    if sys.platform.startswith("win"):
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
            # Enable ENABLE_VIRTUAL_TERMINAL_PROCESSING (0x0004) on stdout handle (-11).
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    try:
        _USE_ANSI = bool(sys.stdout.isatty())
    except Exception:
        _USE_ANSI = False


def safe_print(text: str) -> None:
    """Thread-safe flushed console print."""
    with _PRINT_LOCK:
        try:
            print(text, flush=True)
        except UnicodeEncodeError:
            enc = sys.stdout.encoding or "utf-8"
            fallback = text.encode(enc, errors="replace").decode(enc, errors="replace")
            print(fallback, flush=True)


def _colorize(text: str, color: str) -> str:
    if not _USE_ANSI:
        return text
    code = ANSI_COLORS.get(color, "")
    return f"{code}{text}{ANSI_RESET}" if code else text


def format_short_preview(text: str, max_len: int = 68) -> str:
    one_line = " ".join(text.split())
    if len(one_line) <= max_len:
        return one_line
    return one_line[: max_len - 3] + "..."


def pro_log(tag: str, tag_color: str, message: str, msg_color: str = "Gray") -> None:
    ts = now_hms()
    if _USE_ANSI:
        line = (
            f"{_colorize(f'[{ts}]', 'DarkGray')} "
            f"{_colorize(f'[{tag}]', tag_color)} "
            f"{_colorize(message, msg_color)}"
        )
    else:
        line = f"[{ts}] [{tag}] {message}"
    safe_print(line)


def now_hms() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


def get_os_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    sys_name = platform.system().lower()
    if sys_name in ("windows", "darwin", "linux"):
        return sys_name
    return "linux"


def is_admin_user() -> bool:
    try:
        if sys.platform.startswith("win"):
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        if hasattr(os, "geteuid"):
            return os.geteuid() == 0
    except Exception:
        pass
    return False


def compute_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def get_system_info() -> dict[str, Any]:
    os_name = get_os_name()
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
    try:
        cwd = os.getcwd()
    except Exception:
        cwd = ""
    return {
        "hostname": socket.gethostname(),
        "os": os_name,
        "arch": platform.machine() or "unknown",
        "user": user,
        "cwd": cwd,
        "shell": "powershell" if os_name == "windows" else "/bin/sh",
        "is_admin": is_admin_user(),
    }


def print_connected_banner(hostname: str, is_admin: bool = False, resumed: bool = False) -> None:
    if resumed:
        pro_log("LIVE", "Green", "加密通道已恢复", "Gray")
        return
    role_text = "管理员" if is_admin else "标准用户"
    rule = "=" * 70
    lines = [
        _colorize(rule, "DarkCyan"),
        _colorize("  远程协助 · 已连接", "Green"),
        _colorize("  保持窗口打开即可，结束点右上角 × 关闭", "Gray"),
        _colorize(f"  主机: {hostname}  |  权限: {role_text}  |  通道: TLS 加密已就绪", "DarkGray"),
        _colorize(rule, "DarkCyan"),
        "",
    ]
    safe_print("\n".join(lines))


def append_query_param(base_url: str, key: str, value: str) -> str:
    sep = "&" if "?" in base_url else "?"
    return f"{base_url}{sep}{quote(key, safe='')}={quote(value, safe='')}"


def get_connectivity_probe_targets(ws_base_url: str | None = None) -> list[tuple[str, int]]:
    targets: list[tuple[str, int]] = []
    raw_url = (_ACTIVE_WS_URL if ws_base_url is None else ws_base_url).strip()
    if raw_url:
        try:
            parsed = urlsplit(raw_url)
            host = parsed.hostname
            if host:
                port = parsed.port or (443 if parsed.scheme.lower() in ("wss", "https") else 80)
                targets.append((host, int(port)))
        except ValueError:
            pass
    targets.append(("223.5.5.5", 53))
    targets.append(("1.1.1.1", 53))
    return targets


def _apply_mask(data: bytes, mask: bytes) -> bytes:
    """Fast stdlib XOR masking in 64 KiB chunks."""
    n = len(data)
    if n == 0:
        return b""
    out = bytearray(n)
    chunk_size = 65536
    full_block = mask * (chunk_size // 4)
    offset = 0
    while offset < n:
        end = min(offset + chunk_size, n)
        chunk = data[offset:end]
        clen = end - offset
        m_slice = full_block[:clen] if clen < chunk_size else full_block
        xored = (int.from_bytes(chunk, "big") ^ int.from_bytes(m_slice, "big")).to_bytes(clen, "big")
        out[offset:end] = xored
        offset = end
    return bytes(out)


class WebSocketError(Exception):
    """WebSocket protocol or connection error."""


class WebSocketAuthRejected(WebSocketError):
    """Server rejected WebSocket upgrade with HTTP 401/403/410."""

    def __init__(self, status_code: int, status_line: str) -> None:
        super().__init__(f"WebSocket auth rejected ({status_code}): {status_line}")
        self.status_code = status_code
        self.status_line = status_line


class WebSocketClosed(WebSocketError):
    """WebSocket closed cleanly or by remote peer."""


class StdlibWebSocketClient:
    """Minimal, spec-compliant RFC 6455 client over stdlib socket + ssl.

    All socket reads and writes execute on a single I/O loop thread via an
    outbound queue so OpenSSL SSLSocket never faces concurrent SSL_read/SSL_write.
    """

    def __init__(self, url: str, connect_timeout: float = 15.0) -> None:
        self.url = url
        self.connect_timeout = connect_timeout
        self._sock: socket.socket | ssl.SSLSocket | None = None
        self._buf = bytearray()
        self._outbox: queue.Queue[tuple[int, bytes]] = queue.Queue()
        self._closed = False
        self.last_rx_monotonic = time.monotonic()
        self._frag_opcode: int | None = None
        self._fragments: list[bytes] = []
        self._frag_total_len = 0

    def connect(self) -> None:
        parsed = urlsplit(self.url)
        scheme = parsed.scheme.lower()
        if scheme not in ("ws", "wss"):
            raise WebSocketError(f"Unsupported WebSocket scheme: {scheme!r}")
        host = parsed.hostname
        if not host:
            raise WebSocketError(f"Missing hostname in URL: {self.url!r}")
        port = parsed.port or (443 if scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        raw_sock = socket.create_connection((host, port), timeout=self.connect_timeout)
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        if scheme == "wss":
            ctx = ssl.create_default_context()
            sock: socket.socket | ssl.SSLSocket = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        self._sock = sock
        self._buf.clear()
        self._frag_opcode = None
        self._fragments.clear()
        self._frag_total_len = 0
        self._closed = False

        host_for_hdr = f"[{host}]" if ":" in host else host
        if (scheme == "wss" and port == 443) or (scheme == "ws" and port == 80):
            host_header = host_for_hdr
        else:
            host_header = f"{host_for_hdr}:{port}"

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"User-Agent: RemoteHelper/3.0\r\n"
            f"\r\n"
        ).encode("ascii")

        sock.sendall(req)

        header_end = -1
        while header_end == -1:
            chunk = sock.recv(4096)
            if not chunk:
                raise WebSocketError("Connection closed during WebSocket handshake")
            self._buf.extend(chunk)
            header_end = self._buf.find(b"\r\n\r\n")
            if len(self._buf) > 65536 and header_end == -1:
                raise WebSocketError("WebSocket handshake response headers too large")

        header_bytes = bytes(self._buf[:header_end])
        del self._buf[: header_end + 4]

        lines = header_bytes.decode("iso-8859-1").split("\r\n")
        if not lines:
            raise WebSocketError("Empty HTTP handshake response")
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2:
            raise WebSocketError(f"Malformed HTTP handshake response: {lines[0]}")
        try:
            status_code = int(status_parts[1])
        except ValueError as exc:
            raise WebSocketError(f"Invalid HTTP status code: {lines[0]}") from exc
        if status_code in (401, 403, 410):
            raise WebSocketAuthRejected(status_code, lines[0])
        if status_code != 101:
            raise WebSocketError(f"WebSocket upgrade rejected: {lines[0]}")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        actual_accept = headers.get("sec-websocket-accept", "")
        if actual_accept != expected_accept:
            raise WebSocketError(
                f"Invalid Sec-WebSocket-Accept header: got {actual_accept!r}, expected {expected_accept!r}"
            )

        sock.settimeout(0.2)
        self.last_rx_monotonic = time.monotonic()

    def close(self, send_close_frame: bool = False) -> None:
        if send_close_frame and not self._closed:
            try:
                self._send_frame_now(OP_CLOSE, struct.pack("!H", 1000))
            except Exception:
                pass
        self._closed = True
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

    def enqueue_frame(self, opcode: int, payload: bytes = b"") -> None:
        """Thread-safe: queue a frame to be sent by the I/O loop thread."""
        if not self._closed:
            self._outbox.put((opcode, payload))

    def enqueue_json(self, obj: dict[str, Any]) -> None:
        """Thread-safe: queue a JSON text message to be sent by the I/O loop thread."""
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        self.enqueue_frame(OP_TEXT, text.encode("utf-8"))

    def send_json_now(self, obj: dict[str, Any]) -> None:
        """Direct JSON send on the I/O thread (e.g., bye before closing)."""
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        self._send_frame_now(OP_TEXT, text.encode("utf-8"))

    def _send_frame_now(self, opcode: int, payload: bytes = b"") -> None:
        """Send a masked RFC 6455 client frame directly (I/O thread only)."""
        if self._closed or self._sock is None:
            raise WebSocketClosed("Socket is closed")
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked_payload = _apply_mask(payload, mask)

        prev_timeout = self._sock.gettimeout()
        try:
            self._sock.settimeout(30.0)
            self._sock.sendall(bytes(header) + masked_payload)
        finally:
            try:
                if self._sock is not None:
                    self._sock.settimeout(prev_timeout)
            except Exception:
                pass

    def flush_outbox(self) -> int:
        """Send all queued outbound frames on the I/O thread. Returns count sent."""
        sent = 0
        while True:
            try:
                opcode, payload = self._outbox.get_nowait()
            except queue.Empty:
                break
            self._send_frame_now(opcode, payload)
            sent += 1
        return sent

    def _has_readable_data(self, wait_sec: float) -> bool:
        if len(self._buf) > 0:
            return True
        sock = self._sock
        if sock is None or self._closed:
            return False
        if isinstance(sock, ssl.SSLSocket):
            try:
                if sock.pending() > 0:
                    return True
            except Exception:
                pass
        try:
            readable, _, _ = select.select([sock], [], [], wait_sec)
            return bool(readable)
        except OSError as exc:
            raise WebSocketError(f"Socket select error: {exc}") from exc

    def _recv_exact(self, n: int, stop_event: threading.Event, frame_deadline_sec: float = 30.0) -> bytes:
        deadline = time.monotonic() + frame_deadline_sec
        while len(self._buf) < n:
            if stop_event.is_set() or self._closed or self._sock is None:
                raise WebSocketClosed("Connection stopped")
            if time.monotonic() > deadline:
                raise WebSocketError("Timed out reading incomplete WebSocket frame")
            try:
                chunk = self._sock.recv(max(4096, n - len(self._buf)))
            except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                continue
            except OSError as exc:
                raise WebSocketError(f"Socket read error: {exc}") from exc
            if not chunk:
                raise WebSocketClosed("Remote peer closed connection")
            self._buf.extend(chunk)
            self.last_rx_monotonic = time.monotonic()

        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    def poll_text(self, stop_event: threading.Event, wait_sec: float = 0.05) -> str | None:
        """Poll for the next complete text message (I/O thread only)."""
        while True:
            if stop_event.is_set() or self._closed or self._sock is None:
                raise WebSocketClosed("Connection stopped")

            if len(self._buf) == 0:
                if not self._has_readable_data(wait_sec):
                    return None
                try:
                    chunk = self._sock.recv(16384)
                except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                    return None
                except OSError as exc:
                    raise WebSocketError(f"Socket read error: {exc}") from exc
                if not chunk:
                    raise WebSocketClosed("Remote peer closed connection")
                self._buf.extend(chunk)
                self.last_rx_monotonic = time.monotonic()

            b1, b2 = self._recv_exact(2, stop_event)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            payload_len = b2 & 0x7F

            if payload_len == 126:
                (payload_len,) = struct.unpack("!H", self._recv_exact(2, stop_event))
            elif payload_len == 127:
                (payload_len,) = struct.unpack("!Q", self._recv_exact(8, stop_event))

            if payload_len > MAX_FRAME_BYTES:
                raise WebSocketError(f"Inbound frame exceeds {MAX_FRAME_BYTES} bytes ({payload_len})")

            mask_key = self._recv_exact(4, stop_event) if masked else b""
            payload = self._recv_exact(payload_len, stop_event) if payload_len > 0 else b""
            if masked and payload:
                payload = _apply_mask(payload, mask_key)

            if opcode == OP_PING:
                self._send_frame_now(OP_PONG, payload[:125])
                wait_sec = 0.0
                continue
            if opcode == OP_PONG:
                wait_sec = 0.0
                continue
            if opcode == OP_CLOSE:
                close_payload = payload[:2] if len(payload) >= 2 else struct.pack("!H", 1000)
                try:
                    self._send_frame_now(OP_CLOSE, close_payload)
                except Exception:
                    pass
                raise WebSocketClosed("Server sent WebSocket Close frame")

            if opcode in (OP_TEXT, OP_BIN):
                if self._frag_opcode is not None:
                    raise WebSocketError("Unexpected data frame before previous fragmented message finished")
                self._frag_opcode = opcode
                self._fragments = [payload]
                self._frag_total_len = len(payload)
            elif opcode == OP_CONT:
                if self._frag_opcode is None:
                    raise WebSocketError("Unexpected continuation frame without initial data frame")
                self._frag_total_len += len(payload)
                if self._frag_total_len > MAX_FRAME_BYTES:
                    raise WebSocketError(f"Fragmented message exceeds {MAX_FRAME_BYTES} bytes")
                self._fragments.append(payload)
            else:
                raise WebSocketError(f"Unsupported WebSocket opcode: 0x{opcode:x}")

            if fin:
                full_payload = b"".join(self._fragments)
                msg_opcode = self._frag_opcode
                self._fragments.clear()
                self._frag_opcode = None
                self._frag_total_len = 0
                if msg_opcode == OP_TEXT:
                    return full_payload.decode("utf-8", errors="replace")

            wait_sec = 0.0


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Kill the subprocess and all descendant processes cleanly."""
    if proc.poll() is not None:
        return
    if sys.platform.startswith("win"):
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:
        pass


class RollingTailBuffer:
    """Thread-safe rolling byte tail buffer capped at `max_bytes`."""

    def __init__(self, max_bytes: int = MAX_JOB_BUFFER_BYTES) -> None:
        self.max_bytes = max_bytes
        self._buf = bytearray()
        self._lock = threading.Lock()

    def append(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            self._buf.extend(data)
            # Trim lazily to amortize slice shifts on high-volume output.
            if len(self._buf) > self.max_bytes + 65536:
                del self._buf[: len(self._buf) - self.max_bytes]

    def tail_text(self, tail_bytes: int) -> str:
        with self._lock:
            if tail_bytes <= 0 or len(self._buf) == 0:
                return ""
            take = min(tail_bytes, self.max_bytes, len(self._buf))
            raw = bytes(self._buf[-take:])
        return raw.decode("utf-8", errors="replace")


class CommandJob:
    """Represents one running or recently finished background command job."""

    def __init__(self, job_id: str, proc: subprocess.Popen[bytes], max_duration_sec: float) -> None:
        self.job_id = job_id
        self.proc = proc
        self.max_duration_sec = max_duration_sec
        self.started_at = time.monotonic()
        self.finished_at: float | None = None
        self.status = "running"  # "running" | "done" | "cancelled"
        self.exit_code: int | None = None
        self.timed_out = False
        self.stdout_buf = RollingTailBuffer(MAX_JOB_BUFFER_BYTES)
        self.stderr_buf = RollingTailBuffer(MAX_JOB_BUFFER_BYTES)
        self.done_event = threading.Event()
        self._lock = threading.Lock()

        self._t_out = threading.Thread(
            target=self._drain_pipe, args=(proc.stdout, self.stdout_buf), daemon=True
        )
        self._t_err = threading.Thread(
            target=self._drain_pipe, args=(proc.stderr, self.stderr_buf), daemon=True
        )
        self._t_out.start()
        self._t_err.start()
        self._t_watch = threading.Thread(target=self._watch_loop, daemon=True)
        self._t_watch.start()

    @staticmethod
    def _drain_pipe(stream: Any, buf: RollingTailBuffer) -> None:
        try:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                buf.append(chunk)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def _watch_loop(self) -> None:
        deadline = self.started_at + self.max_duration_sec
        while True:
            rc = self.proc.poll()
            if rc is not None:
                break
            now = time.monotonic()
            if now >= deadline:
                with self._lock:
                    if self.status == "running":
                        self.timed_out = True
                _kill_process_tree(self.proc)
                try:
                    self.proc.wait(timeout=3.0)
                except Exception:
                    pass
                break
            time.sleep(min(0.1, max(0.02, deadline - now)))

        self._t_out.join(timeout=3.0)
        self._t_err.join(timeout=3.0)

        was_running = False
        with self._lock:
            if self.status == "running":
                was_running = True
                self.status = "done"
                if self.timed_out:
                    self.exit_code = -1
                else:
                    rc = self.proc.returncode
                    self.exit_code = int(rc) if rc is not None else -1
            if self.finished_at is None:
                self.finished_at = time.monotonic()
            exit_code_snapshot = self.exit_code
            timed_out_snapshot = self.timed_out
        if was_running:
            elapsed_str = f"{self.elapsed():.2f}s"
            if timed_out_snapshot:
                pro_log("EXIT -1", "Yellow", f"({elapsed_str}, 超时已终止)", "DarkGray")
            elif exit_code_snapshot == 0:
                pro_log("DONE", "Green", f"({elapsed_str})", "DarkGray")
            else:
                pro_log(f"EXIT {exit_code_snapshot}", "Yellow", f"({elapsed_str})", "DarkGray")
        self.done_event.set()

    def elapsed(self) -> float:
        end = self.finished_at if self.finished_at is not None else time.monotonic()
        return max(0.0, end - self.started_at)

    def cancel(self) -> tuple[bool, str]:
        with self._lock:
            if self.status == "cancelled":
                return True, "cancelled"
            if self.status != "running":
                return False, self.status
            self.status = "cancelled"
            self.exit_code = -1
            self.finished_at = time.monotonic()

        _kill_process_tree(self.proc)
        try:
            self.proc.wait(timeout=3.0)
        except Exception:
            pass
        self._t_out.join(timeout=2.0)
        self._t_err.join(timeout=2.0)
        self.done_event.set()
        return True, "cancelled"

    def snapshot(self, tail_bytes: int) -> dict[str, Any]:
        with self._lock:
            status = self.status
            exit_code = self.exit_code
            timed_out = self.timed_out
        return {
            "status": status,
            "job_id": self.job_id,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "elapsed_sec": round(self.elapsed(), 2),
            "stdout_tail": self.stdout_buf.tail_text(tail_bytes),
            "stderr_tail": self.stderr_buf.tail_text(tail_bytes),
        }


class JobRegistry:
    """Tracks running and recently completed command jobs for this probe."""

    def __init__(self) -> None:
        self._jobs: dict[str, CommandJob] = {}
        self._lock = threading.Lock()

    def add(self, job: CommandJob) -> None:
        with self._lock:
            self._gc_locked()
            self._jobs[job.job_id] = job

    def get(self, job_id: str) -> CommandJob | None:
        with self._lock:
            self._gc_locked()
            return self._jobs.get(job_id)

    def _gc_locked(self) -> None:
        now = time.monotonic()
        expired = [
            jid
            for jid, job in self._jobs.items()
            if job.finished_at is not None and (now - job.finished_at) > FINISHED_JOB_TTL_SEC
        ]
        for jid in expired:
            self._jobs.pop(jid, None)

    def cancel_all(self) -> None:
        with self._lock:
            jobs = list(self._jobs.values())
        for job in jobs:
            if job.status == "running":
                try:
                    job.cancel()
                except Exception:
                    pass


JOBS = JobRegistry()


def handle_system_info(_args: dict[str, Any]) -> dict[str, Any]:
    pro_log("INFO", "Cyan", "读取系统环境信息", "Gray")
    return get_system_info()


def handle_run_command(args: dict[str, Any]) -> dict[str, Any]:
    command = args.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("Missing or empty 'command'")

    cwd = args.get("cwd")
    if cwd is not None:
        if not isinstance(cwd, str):
            raise ValueError("'cwd' must be a string")
        cwd = cwd.strip() or None
        if cwd is not None:
            cwd = os.path.expanduser(cwd)
            if not os.path.isdir(cwd):
                raise ValueError(f"Working directory does not exist: {cwd}")

    raw_wait = args.get("wait_sec")
    raw_max_dur = args.get("max_duration_sec")
    raw_legacy_timeout = args.get("timeout_sec")

    if raw_wait is None:
        if raw_legacy_timeout is not None:
            try:
                wait_sec = float(raw_legacy_timeout)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Invalid 'timeout_sec': {raw_legacy_timeout!r}") from exc
        else:
            wait_sec = DEFAULT_WAIT_SEC
    else:
        try:
            wait_sec = float(raw_wait)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid 'wait_sec': {raw_wait!r}") from exc
    wait_sec = max(MIN_WAIT_SEC, min(wait_sec, MAX_WAIT_SEC))

    if raw_max_dur is None:
        if raw_legacy_timeout is not None and raw_wait is None:
            max_duration_sec = float(raw_legacy_timeout)
        else:
            max_duration_sec = DEFAULT_MAX_DURATION_SEC
    else:
        try:
            max_duration_sec = float(raw_max_dur)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid 'max_duration_sec': {raw_max_dur!r}") from exc
    max_duration_sec = max(MIN_MAX_DURATION_SEC, min(max_duration_sec, MAX_MAX_DURATION_SEC))

    pro_log("EXEC", "Cyan", format_short_preview(command, 68), "White")

    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")

    if sys.platform.startswith("win"):
        ps_prelude = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "try { [Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; "
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        )
        full_script = ps_prelude + command
        encoded = base64.b64encode(full_script.encode("utf-16le")).decode("ascii")
        cmd_argv = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            encoded,
        ]
        popen_kwargs: dict[str, Any] = {
            "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
        }
    else:
        cmd_argv = ["/bin/sh", "-c", command]
        popen_kwargs = {"start_new_session": True}

    proc = subprocess.Popen(
        cmd_argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **popen_kwargs,
    )

    job_id = str(uuid.uuid4())
    job = CommandJob(job_id=job_id, proc=proc, max_duration_sec=max_duration_sec)
    JOBS.add(job)

    finished_in_time = job.done_event.wait(timeout=wait_sec)
    if finished_in_time:
        return {
            "status": job.status,
            "job_id": job.job_id,
            "exit_code": job.exit_code if job.exit_code is not None else -1,
            "stdout": job.stdout_buf.tail_text(DONE_OUTPUT_CAP_BYTES),
            "stderr": job.stderr_buf.tail_text(DONE_OUTPUT_CAP_BYTES),
            "timed_out": job.timed_out,
            "elapsed_sec": round(job.elapsed(), 2),
        }

    pro_log("BG", "Yellow", "转入后台继续执行...", "Gray")
    return {
        "status": "running",
        "job_id": job.job_id,
        "elapsed_sec": round(job.elapsed(), 2),
        "stdout_tail": job.stdout_buf.tail_text(DEFAULT_TAIL_BYTES),
        "stderr_tail": job.stderr_buf.tail_text(DEFAULT_TAIL_BYTES),
    }


def handle_job_status(args: dict[str, Any]) -> dict[str, Any]:
    job_id = args.get("job_id")
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("Missing or empty 'job_id'")
    job = JOBS.get(job_id.strip())
    if job is None:
        raise KeyError(f"Job not found: {job_id}")

    raw_tail = args.get("tail_bytes")
    if raw_tail is None:
        tail_bytes = DEFAULT_TAIL_BYTES
    else:
        try:
            tail_bytes = int(raw_tail)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid 'tail_bytes': {raw_tail!r}") from exc
        tail_bytes = max(0, min(tail_bytes, MAX_TAIL_BYTES))

    return job.snapshot(tail_bytes=tail_bytes)


def handle_job_cancel(args: dict[str, Any]) -> dict[str, Any]:
    job_id = args.get("job_id")
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("Missing or empty 'job_id'")
    job = JOBS.get(job_id.strip())
    if job is None:
        raise KeyError(f"Job not found: {job_id}")

    cancelled, status = job.cancel()
    if cancelled:
        pro_log("STOP", "Yellow", "已终止后台任务", "Gray")
    return {
        "job_id": job.job_id,
        "cancelled": cancelled,
        "status": status,
    }


def handle_read_file(args: dict[str, Any]) -> dict[str, Any]:
    path = args.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing or empty 'path'")
    resolved = os.path.abspath(os.path.expanduser(path))
    pro_log("READ", "Cyan", format_short_preview(resolved, 68), "Gray")
    if not os.path.exists(resolved):
        raise FileNotFoundError(f"File not found: {resolved}")
    if os.path.isdir(resolved):
        raise IsADirectoryError(f"Path is a directory: {resolved}")

    raw_max = args.get("max_bytes")
    if raw_max is None:
        max_bytes = DEFAULT_READ_BYTES
    else:
        try:
            max_bytes = int(raw_max)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid 'max_bytes': {raw_max!r}") from exc
        if max_bytes < 0:
            raise ValueError("'max_bytes' must be non-negative")
        max_bytes = min(max_bytes, MAX_READ_BYTES)

    file_size = os.path.getsize(resolved)
    with open(resolved, "rb") as f:
        raw = f.read(max_bytes + 1)

    truncated = len(raw) > max_bytes or file_size > max_bytes
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]

    content = raw.decode("utf-8", errors="replace")
    return {
        "content": content,
        "truncated": truncated,
        "size": file_size,
    }


def handle_write_file(args: dict[str, Any]) -> dict[str, Any]:
    path = args.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing or empty 'path'")
    content = args.get("content")
    if not isinstance(content, str):
        raise ValueError("Missing or non-string 'content'")

    resolved = os.path.abspath(os.path.expanduser(path))
    pro_log("EDIT", "Yellow", format_short_preview(resolved, 68), "Gray")
    parent = os.path.dirname(resolved)
    if parent:
        os.makedirs(parent, exist_ok=True)

    data = content.encode("utf-8")
    with open(resolved, "wb") as f:
        f.write(data)

    return {
        "bytes_written": len(data),
        "path": resolved,
    }


def handle_list_dir(args: dict[str, Any]) -> dict[str, Any]:
    path = args.get("path")
    if path is None or (isinstance(path, str) and not path.strip()):
        resolved = os.getcwd()
    elif isinstance(path, str):
        resolved = os.path.abspath(os.path.expanduser(path))
    else:
        raise ValueError("'path' must be a string")

    pro_log("LIST", "Cyan", format_short_preview(resolved, 68), "Gray")

    if not os.path.exists(resolved):
        raise FileNotFoundError(f"Directory not found: {resolved}")
    if not os.path.isdir(resolved):
        raise NotADirectoryError(f"Path is not a directory: {resolved}")

    entries: list[dict[str, Any]] = []
    with os.scandir(resolved) as it:
        for entry in it:
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            size = 0
            if not is_dir:
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    size = 0
            entries.append({"name": entry.name, "is_dir": is_dir, "size": size})

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower(), e["name"]))
    return {"entries": entries[:MAX_LIST_DIR_ENTRIES]}


def handle_edit_file(args: dict[str, Any]) -> dict[str, Any]:
    path = args.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing or empty 'path'")
    old_text = args.get("old_text")
    if not isinstance(old_text, str) or not old_text:
        raise ValueError("Missing or empty 'old_text'")
    new_text = args.get("new_text")
    if not isinstance(new_text, str):
        raise ValueError("Missing or non-string 'new_text'")
    replace_all = bool(args.get("replace_all", False))
    do_backup = bool(args.get("backup", True))

    resolved = os.path.abspath(os.path.expanduser(path))
    pro_log("EDIT", "Yellow", format_short_preview(resolved, 68), "Gray")
    if not os.path.exists(resolved):
        raise FileNotFoundError(f"File not found: {resolved}")
    if os.path.isdir(resolved):
        raise IsADirectoryError(f"Path is a directory: {resolved}")

    with open(resolved, "rb") as f:
        raw_bytes = f.read()

    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    text = (raw_bytes[3:] if has_bom else raw_bytes).decode("utf-8", errors="replace")

    match_count = text.count(old_text)
    if match_count == 0:
        raise ValueError(f"old_text not found in file: {resolved}")
    if match_count > 1 and not replace_all:
        raise ValueError(
            f"old_text matched {match_count} times in {resolved}; set replace_all=true or provide more context"
        )

    backup_path: str | None = None
    if do_backup:
        candidate = f"{resolved}.bak"
        if os.path.exists(candidate):
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            candidate = f"{resolved}.bak.{stamp}"
            seq = 1
            while os.path.exists(candidate):
                candidate = f"{resolved}.bak.{stamp}.{seq}"
                seq += 1
        with open(candidate, "wb") as bf:
            bf.write(raw_bytes)
        backup_path = candidate

    if replace_all:
        updated_text = text.replace(old_text, new_text)
        replacements = match_count
    else:
        updated_text = text.replace(old_text, new_text, 1)
        replacements = 1

    body_bytes = updated_text.encode("utf-8")
    out_bytes = (b"\xef\xbb\xbf" + body_bytes) if has_bom else body_bytes
    with open(resolved, "wb") as f:
        f.write(out_bytes)

    return {
        "path": resolved,
        "backup_path": backup_path,
        "replacements": replacements,
        "bytes_written": len(out_bytes),
    }


def handle_file_write_chunk(args: dict[str, Any]) -> dict[str, Any]:
    path = args.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing or empty 'path'")
    raw_offset = args.get("offset")
    if isinstance(raw_offset, bool) or raw_offset is None:
        raise ValueError("Missing or invalid 'offset'")
    try:
        offset = int(raw_offset)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid 'offset': {raw_offset!r}") from exc
    if offset < 0:
        raise ValueError("'offset' must be >= 0")

    data_b64 = args.get("data_b64")
    if not isinstance(data_b64, str):
        raise ValueError("Missing or non-string 'data_b64'")
    chunk_bytes = base64.b64decode(data_b64.encode("ascii"), validate=True) if data_b64 else b""
    if offset + len(chunk_bytes) > MAX_TRANSFER_BYTES:
        raise ValueError(f"Transfer exceeds maximum size of 20 MiB ({MAX_TRANSFER_BYTES} bytes)")

    truncate = bool(args.get("truncate", False))
    is_final = bool(args.get("final", False))
    expected_sha = args.get("expected_sha256")
    expected_sha_clean = expected_sha.strip().lower() if isinstance(expected_sha, str) and expected_sha.strip() else ""

    resolved = os.path.abspath(os.path.expanduser(path))
    if offset == 0:
        pro_log("UP", "Yellow", format_short_preview(resolved, 68), "Gray")
    if os.path.isdir(resolved):
        raise IsADirectoryError(f"Path is a directory: {resolved}")
    parent = os.path.dirname(resolved)
    if parent:
        os.makedirs(parent, exist_ok=True)

    mode = "wb" if (offset == 0 and truncate) else ("r+b" if os.path.exists(resolved) else "wb")
    with open(resolved, mode) as f:
        if offset > 0:
            f.seek(offset)
        if chunk_bytes:
            f.write(chunk_bytes)
        f.flush()
        f.seek(0, os.SEEK_END)
        file_size = f.tell()

    result: dict[str, Any] = {
        "path": resolved,
        "offset": offset,
        "bytes_written": len(chunk_bytes),
        "size": file_size,
    }
    if is_final:
        actual_sha = compute_file_sha256(resolved)
        if expected_sha_clean and actual_sha != expected_sha_clean:
            raise ValueError(f"SHA-256 mismatch for {resolved}: expected {expected_sha_clean}, got {actual_sha}")
        result["sha256"] = actual_sha
    return result


def handle_file_read_chunk(args: dict[str, Any]) -> dict[str, Any]:
    path = args.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing or empty 'path'")
    raw_offset = args.get("offset")
    if isinstance(raw_offset, bool) or raw_offset is None:
        raise ValueError("Missing or invalid 'offset'")
    try:
        offset = int(raw_offset)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid 'offset': {raw_offset!r}") from exc
    if offset < 0:
        raise ValueError("'offset' must be >= 0")

    raw_len = args.get("length")
    if raw_len is None:
        length = MAX_CHUNK_BYTES
    else:
        try:
            length = int(raw_len)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid 'length': {raw_len!r}") from exc
        if length < 1:
            raise ValueError("'length' must be >= 1")
        length = min(length, MAX_CHUNK_BYTES)

    resolved = os.path.abspath(os.path.expanduser(path))
    if offset == 0:
        pro_log("DOWN", "Cyan", format_short_preview(resolved, 68), "Gray")
    if not os.path.exists(resolved):
        raise FileNotFoundError(f"File not found: {resolved}")
    if os.path.isdir(resolved):
        raise IsADirectoryError(f"Path is a directory: {resolved}")

    total_size = os.path.getsize(resolved)
    if total_size > MAX_TRANSFER_BYTES:
        raise ValueError(f"File exceeds maximum transfer size of 20 MiB ({total_size} bytes)")

    raw = b""
    if offset < total_size:
        with open(resolved, "rb") as f:
            f.seek(offset)
            raw = f.read(length)

    bytes_read = len(raw)
    eof = (offset + bytes_read) >= total_size
    result: dict[str, Any] = {
        "path": resolved,
        "offset": offset,
        "bytes_read": bytes_read,
        "total_size": total_size,
        "data_b64": base64.b64encode(raw).decode("ascii") if raw else "",
        "eof": eof,
    }
    if eof:
        result["sha256"] = compute_file_sha256(resolved)
    return result


def handle_quick_diagnose(args: dict[str, Any]) -> dict[str, Any]:
    t0 = time.monotonic()
    pro_log("DIAG", "Cyan", "执行系统环境体检", "Gray")

    raw_ev = args.get("event_count")
    event_count = 10
    if raw_ev is not None:
        try:
            event_count = max(0, min(int(raw_ev), 30))
        except (TypeError, ValueError):
            event_count = 10

    sys_info = get_system_info()
    os_version = platform.platform()
    uptime_sec = 0
    cpu_load_pct: float | None = None
    mem_total_mb = 0
    mem_free_mb = 0
    mem_used_pct = 0.0
    disks: list[dict[str, Any]] = []
    ips: list[str] = []
    dns: list[str] = []
    proxy_enabled = False
    proxy_server = ""
    proxy_override = ""
    recent_errors: list[dict[str, Any]] = []

    if sys.platform.startswith("win"):
        try:
            uptime_sec = int(ctypes.windll.kernel32.GetTickCount64() // 1000)
        except Exception:
            pass
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            ms = MEMORYSTATUSEX()
            ms.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                mem_total_mb = round(ms.ullTotalPhys / (1024 * 1024))
                mem_free_mb = round(ms.ullAvailPhys / (1024 * 1024))
                if mem_total_mb > 0:
                    mem_used_pct = round(((mem_total_mb - mem_free_mb) * 100.0) / mem_total_mb, 1)
        except Exception:
            pass
        try:
            import shutil
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for idx in range(26):
                if bitmask & (1 << idx):
                    drive = f"{chr(65 + idx)}:\\"
                    if ctypes.windll.kernel32.GetDriveTypeW(drive) == 3:
                        try:
                            usage = shutil.disk_usage(drive)
                            if usage.total > 0:
                                disks.append({
                                    "mount": drive,
                                    "total_gb": round(usage.total / (1024 ** 3), 2),
                                    "free_gb": round(usage.free / (1024 ** 3), 2),
                                    "free_pct": round((usage.free * 100.0) / usage.total, 1),
                                })
                        except Exception:
                            pass
        except Exception:
            pass
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ) as key:
                try:
                    proxy_enabled = bool(winreg.QueryValueEx(key, "ProxyEnable")[0])
                except OSError:
                    pass
                try:
                    proxy_server = str(winreg.QueryValueEx(key, "ProxyServer")[0] or "")
                except OSError:
                    pass
                try:
                    proxy_override = str(winreg.QueryValueEx(key, "ProxyOverride")[0] or "")
                except OSError:
                    pass
        except Exception:
            pass
        if event_count > 0:
            try:
                ps_ev = (
                    "$ProgressPreference='SilentlyContinue';"
                    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                    f"$ev=@(Get-WinEvent -FilterHashtable @{{LogName=@('System','Application');Level=@(1,2)}} -MaxEvents {event_count} -ErrorAction SilentlyContinue);"
                    "$out=@($ev|ForEach-Object{@{"
                    "time=if($_.TimeCreated){$_.TimeCreated.ToString('s')}else{''};"
                    "source=[string]$_.ProviderName;"
                    "id=[int]$_.Id;"
                    "message=if($_.Message){($_.Message -replace '[\\r\\n\\t]+',' ').Trim()}else{''}"
                    "}});"
                    "ConvertTo-Json -InputObject $out -Compress -Depth 4"
                )
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_ev],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                raw_ev_json = r.stdout.decode("utf-8", errors="replace").strip()
                if raw_ev_json:
                    parsed_ev = json.loads(raw_ev_json)
                    if isinstance(parsed_ev, dict):
                        parsed_ev = [parsed_ev]
                    if isinstance(parsed_ev, list):
                        for item in parsed_ev[:event_count]:
                            if isinstance(item, dict):
                                recent_errors.append({
                                    "time": str(item.get("time", "")),
                                    "source": str(item.get("source", "")),
                                    "id": int(item.get("id", 0)),
                                    "message": format_short_preview(str(item.get("message", "")), 300),
                                })
            except Exception:
                pass
    else:
        # Unix (Linux / macOS)
        try:
            if os.path.exists("/proc/uptime"):
                with open("/proc/uptime", "r", encoding="utf-8") as f:
                    uptime_sec = int(float(f.read().split()[0]))
            elif sys.platform == "darwin":
                out = subprocess.check_output(["sysctl", "-n", "kern.boottime"], timeout=3).decode("utf-8", "replace")
                import re as _re
                m = _re.search(r"sec\s*=\s*(\d+)", out)
                if m:
                    uptime_sec = max(0, int(time.time()) - int(m.group(1)))
        except Exception:
            pass
        try:
            load1 = os.getloadavg()[0]
            ncpu = os.cpu_count() or 1
            cpu_load_pct = round(min(100.0, (load1 / ncpu) * 100.0), 1)
        except Exception:
            pass
        try:
            if os.path.exists("/proc/meminfo"):
                mi: dict[str, int] = {}
                with open("/proc/meminfo", "r", encoding="utf-8") as f:
                    for ln in f:
                        parts = ln.split()
                        if len(parts) >= 2:
                            mi[parts[0].rstrip(":")] = int(parts[1])
                tot_kb = mi.get("MemTotal", 0)
                avail_kb = mi.get("MemAvailable", mi.get("MemFree", 0))
                if tot_kb > 0:
                    mem_total_mb = round(tot_kb / 1024)
                    mem_free_mb = round(avail_kb / 1024)
                    mem_used_pct = round(((mem_total_mb - mem_free_mb) * 100.0) / mem_total_mb, 1)
        except Exception:
            pass
        try:
            import shutil
            usage = shutil.disk_usage("/")
            if usage.total > 0:
                disks.append({
                    "mount": "/",
                    "total_gb": round(usage.total / (1024 ** 3), 2),
                    "free_gb": round(usage.free / (1024 ** 3), 2),
                    "free_pct": round((usage.free * 100.0) / usage.total, 1),
                })
        except Exception:
            pass
        try:
            if os.path.exists("/etc/resolv.conf"):
                with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        s = ln.strip()
                        if s.startswith("nameserver "):
                            ip = s.split()[1]
                            if ip not in dns:
                                dns.append(ip)
        except Exception:
            pass

    # Local IP discovery (works cross-platform)
    try:
        for fam, _, _, _, sockaddr in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = sockaddr[0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("223.5.5.5", 53))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    ips.append(ip)
            finally:
                s.close()
        except Exception:
            pass

    env_proxy: dict[str, str] = {}
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        v = os.environ.get(k) or os.environ.get(k.lower()) or ""
        if v.strip():
            env_proxy[k] = v.strip()

    internet_ok = False
    for host, port in get_connectivity_probe_targets():
        try:
            s = socket.create_connection((host, port), timeout=1.5)
            s.close()
            internet_ok = True
            break
        except Exception:
            pass

    elapsed_str = f"{time.monotonic() - t0:.2f}s"
    pro_log("DONE", "Green", f"({elapsed_str})", "DarkGray")

    return {
        "hostname": sys_info["hostname"],
        "os_version": os_version,
        "user": sys_info["user"],
        "is_admin": bool(sys_info["is_admin"]),
        "uptime_sec": uptime_sec,
        "cpu_load_pct": cpu_load_pct,
        "memory": {
            "total_mb": mem_total_mb,
            "free_mb": mem_free_mb,
            "used_pct": mem_used_pct,
        },
        "disks": disks,
        "network": {
            "ips": ips,
            "dns": dns,
            "proxy_enabled": proxy_enabled,
            "proxy_server": proxy_server,
            "proxy_override": proxy_override,
            "env_proxy": env_proxy,
            "internet_ok": internet_ok,
        },
        "recent_errors": recent_errors,
    }


TOOL_DISPATCH = {
    "system_info": handle_system_info,
    "quick_diagnose": handle_quick_diagnose,
    "run_command": handle_run_command,
    "job_status": handle_job_status,
    "job_cancel": handle_job_cancel,
    "read_file": handle_read_file,
    "write_file": handle_write_file,
    "edit_file": handle_edit_file,
    "file_write_chunk": handle_file_write_chunk,
    "file_read_chunk": handle_file_read_chunk,
    "list_dir": handle_list_dir,
}


def execute_task_async(ws: StdlibWebSocketClient, msg: dict[str, Any]) -> None:
    task_id = msg.get("id")
    tool = msg.get("tool")
    args = msg.get("args")
    if not isinstance(args, dict):
        args = {}

    try:
        handler = TOOL_DISPATCH.get(tool)
        if handler is None:
            raise ValueError(f"Unknown tool: {tool!r}")
        data = handler(args)
        reply: dict[str, Any] = {
            "type": "result",
            "id": task_id,
            "ok": True,
            "data": data,
        }
    except Exception as exc:
        reply = {
            "type": "result",
            "id": task_id,
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        }

    ws.enqueue_json(reply)


def run_session(
    base_url: str,
    invite_token: str,
    lease_state: dict[str, Any],
    ping_interval: float,
    stop_event: threading.Event,
) -> str:
    """Run one WebSocket session.

    Returns:
      - "kicked": server sent kick -> exit cleanly without reconnecting
      - "bye": local user stopped -> sent bye and exit cleanly
      - "auth_rejected": HTTP 401/403/410 -> stop reconnecting
      - "disconnected": unexpected disconnect -> eligible for lease reconnect
    """
    global _ACTIVE_WS_URL
    _ACTIVE_WS_URL = base_url
    lease_token = str(lease_state.get("lease_token") or "")
    if lease_token:
        target_url = append_query_param(base_url, "lease", lease_token)
    elif invite_token:
        target_url = append_query_param(base_url, "invite", invite_token)
    else:
        target_url = base_url

    ws = StdlibWebSocketClient(target_url)
    outcome = "disconnected"
    sent_bye = False

    try:
        ws.connect()
        info = get_system_info()
        ws.enqueue_json(
            {
                "type": "register",
                "hostname": info["hostname"],
                "os": info["os"],
                "arch": info["arch"],
                "user": info["user"],
                "cwd": info["cwd"],
                "is_admin": bool(info["is_admin"]),
            }
        )
        ws.flush_outbox()

        last_ping = time.monotonic()
        idle_deadline = max(95.0, ping_interval * 3.5 + 15.0)
        while not stop_event.is_set():
            ws.flush_outbox()

            now = time.monotonic()
            if (now - last_ping) >= ping_interval:
                ws.enqueue_json({"type": "ping"})
                ws.flush_outbox()
                last_ping = now

            if (now - ws.last_rx_monotonic) > idle_deadline:
                raise WebSocketError("Connection idle timeout (no server traffic)")

            raw_text = ws.poll_text(stop_event, wait_sec=0.05)
            if raw_text is None:
                continue

            try:
                msg = json.loads(raw_text)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue

            msg_type = msg.get("type")
            if msg_type == "registered":
                new_lease = str(msg.get("lease_token") or "").strip()
                if new_lease:
                    lease_state["lease_token"] = new_lease
                was_registered = bool(lease_state.get("ever_registered"))
                resumed = bool(msg.get("resumed")) or was_registered
                lease_state["ever_registered"] = True
                lease_state["registered_this_session"] = True
                print_connected_banner(hostname=info["hostname"], is_admin=bool(info["is_admin"]), resumed=resumed)
            elif msg_type == "pong":
                continue
            elif msg_type == "kick":
                kick_reason = str(msg.get("reason") or "")
                if kick_reason == "replaced_by_new_session":
                    safe_print("\n" + _colorize("远程协助已结束（已切换为新连接），按任意键关闭此窗口...", "Cyan"))
                else:
                    safe_print("\n" + _colorize("远程协助已结束，按任意键关闭此窗口...", "Cyan"))
                outcome = "kicked"
                break
            elif msg_type == "task":
                t = threading.Thread(target=execute_task_async, args=(ws, msg), daemon=True)
                t.start()
            elif msg_type == "error":
                pro_log("SYNC", "Yellow", "连接提示，请稍候...", "Gray")

        if stop_event.is_set() and outcome == "disconnected":
            outcome = "bye"
            try:
                ws.send_json_now({"type": "bye"})
                sent_bye = True
            except Exception:
                pass
    except WebSocketAuthRejected:
        if lease_token:
            safe_print("\n远程协助已结束，按任意键关闭此窗口...")
        else:
            safe_print("\n连接失败：链接已失效或已被使用，请联系对方重新发送。")
        outcome = "auth_rejected"
    except WebSocketClosed:
        if stop_event.is_set():
            outcome = "bye"
            try:
                ws.send_json_now({"type": "bye"})
                sent_bye = True
            except Exception:
                pass
        else:
            outcome = "disconnected"
    except Exception:
        if stop_event.is_set():
            outcome = "bye"
        else:
            outcome = "disconnected"
    finally:
        ws.close(send_close_frame=(sent_bye or outcome in ("kicked", "bye")))

    return outcome


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    embedded_url = _resolve_placeholder(EMBEDDED_RELAY_WS_URL)
    embedded_invite = _resolve_placeholder(EMBEDDED_INVITE_TOKEN)

    env_url = os.environ.get("RELAY_WS_URL", "").strip()
    env_invite = os.environ.get("RELAY_INVITE_TOKEN", "").strip()
    env_ping = os.environ.get("RELAY_PING_INTERVAL", "").strip()
    default_ping = DEFAULT_PING_INTERVAL
    if env_ping:
        try:
            default_ping = max(1.0, float(env_ping))
        except ValueError:
            pass

    parser = argparse.ArgumentParser(
        prog="helper.py",
        description="Remote technical assistance probe v3.0 (invite + lease reconnect + async jobs).",
    )
    parser.add_argument(
        "--url",
        default=env_url or embedded_url or DEFAULT_WS_URL,
        help="Relay WebSocket URL (required via --url, $RELAY_WS_URL, or relay template)",
    )
    parser.add_argument(
        "--invite",
        default=env_invite or embedded_invite,
        help="One-time invite token for initial WebSocket handshake",
    )
    parser.add_argument(
        "--ping-interval",
        type=float,
        default=default_ping,
        help=f"Heartbeat JSON ping interval in seconds (default: {DEFAULT_PING_INTERVAL:g})",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="Exit immediately on disconnect without waiting for keypress",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    global _ACTIVE_WS_URL
    configure_console()
    args = parse_args(argv)
    base_url = (args.url or "").strip()
    if not base_url:
        safe_print(
            "连接失败：未指定中转服务器地址（请通过对方发送的协助链接运行，或通过 --url / RELAY_WS_URL 指定）。"
        )
        return 2
    if not (base_url.startswith("ws://") or base_url.startswith("wss://")):
        safe_print("连接失败：中转服务器地址格式无效，必须以 ws:// 或 wss:// 开头。")
        return 2
    _ACTIVE_WS_URL = base_url
    invite_token = (args.invite or "").strip()
    ping_interval = max(1.0, float(args.ping_interval))

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_sig)
            except Exception:
                pass

    pro_log("CONN", "DarkCyan", "正在建立加密通道...", "Gray")

    lease_state: dict[str, Any] = {
        "lease_token": "",
        "ever_registered": False,
        "registered_this_session": False,
    }
    backoff_steps = [2, 4, 8, 15, 20]
    backoff_idx = 0
    exit_code = 0

    try:
        while not stop_event.is_set():
            lease_state["registered_this_session"] = False
            outcome = run_session(
                base_url=base_url,
                invite_token=invite_token,
                lease_state=lease_state,
                ping_interval=ping_interval,
                stop_event=stop_event,
            )

            if outcome in ("kicked", "bye"):
                exit_code = 0
                break
            if outcome == "auth_rejected":
                exit_code = 1
                break

            if lease_state.get("registered_this_session"):
                backoff_idx = 0

            if stop_event.is_set():
                break

            delay = backoff_steps[min(backoff_idx, len(backoff_steps) - 1)]
            backoff_idx = min(backoff_idx + 1, len(backoff_steps) - 1)
            pro_log("SYNC", "Yellow", "网络波动，正在自动重连...", "Gray")
            stop_event.wait(delay)
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        JOBS.cancel_all()

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
