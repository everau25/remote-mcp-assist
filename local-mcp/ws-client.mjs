/**
 * Zero-dependency RFC 6455 WebSocket client & HTTP/HTTPS relay client over net/tls.
 *
 * Features:
 * - ws:// and wss:// support with Bearer Authorization header
 * - Optional HTTP CONNECT proxy support (for wss:// and ws://, plus HTTP forward proxy)
 * - Automatic Ping/Pong keepalive and RFC 6455 fragmented text message reassembly
 * - connectAdminWs(): persistent /ws/admin event stream with optional auto-reconnect
 * - waitForAgentConnection(): instant wakeup on snapshot online session or agent_connected
 * - relayHttpRequest(): shared HTTP/HTTPS JSON request helper for index.mjs & web-console.mjs
 *
 * Pure Node.js ESM, zero dependencies.
 */

import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OP_CONTINUATION = 0x0;
const OP_TEXT = 0x1;
const OP_BINARY = 0x2;
const OP_CLOSE = 0x8;
const OP_PING = 0x9;
const OP_PONG = 0xa;

const MAX_WS_MESSAGE_BYTES = 4 * 1024 * 1024; // 4 MiB
const MAX_HTTP_RESPONSE_BYTES = 5 * 1024 * 1024; // 5 MiB

function stripBrackets(host) {
  return String(host || "").replace(/^\[|\]$/g, "");
}

export function parseProxyUrl(rawProxy) {
  const trimmed = typeof rawProxy === "string" ? rawProxy.trim() : "";
  if (!trimmed) return null;
  const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  const parsed = new URL(normalized);
  if (parsed.protocol !== "http:") {
    throw new Error(`Only http:// proxies are supported (got ${parsed.protocol})`);
  }
  return parsed;
}

/**
 * Open a TCP socket (optionally upgraded to TLS) through an HTTP CONNECT proxy.
 */
export function openTunnelViaProxy(proxyUrl, targetHostname, targetPort, useTls, deadlineMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("Proxy CONNECT aborted"));
      return;
    }
    const remaining = () => Math.max(1, deadlineMs - Date.now());
    const proxyPort = proxyUrl.port ? Number(proxyUrl.port) : 80;
    const proxyHost = stripBrackets(proxyUrl.hostname);
    const targetAuthority = `${targetHostname}:${targetPort}`;
    const targetHostBare = stripBrackets(targetHostname);

    let settled = false;
    let activeSock = null;
    const onAbort = () => {
      fail(new Error("Proxy CONNECT aborted"), activeSock);
    };
    const fail = (err, sock) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      if (sock && !sock.destroyed) sock.destroy();
      reject(err);
    };

    const socket = net.connect({ host: proxyHost, port: proxyPort });
    activeSock = socket;
    signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => {
      fail(new Error(`Proxy CONNECT to ${targetAuthority} timed out`), socket);
    }, remaining());

    let headerBuf = Buffer.alloc(0);

    const onError = (err) => fail(new Error(`Proxy connection error: ${err.message}`), socket);
    const onClose = () => fail(new Error("Proxy socket closed during CONNECT handshake"), socket);

    const onData = (chunk) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      if (headerBuf.length > 65536) {
        fail(new Error("Proxy CONNECT response headers exceeded 64 KiB"), socket);
        return;
      }
      const sepIdx = headerBuf.indexOf("\r\n\r\n");
      if (sepIdx === -1) return;

      const headerText = headerBuf.subarray(0, sepIdx).toString("latin1");
      const statusLine = headerText.split("\r\n")[0] || "";
      const match = /^HTTP\/\d+\.\d+\s+(\d{3})/.exec(statusLine);
      if (!match || Number(match[1]) !== 200) {
        fail(new Error(`Proxy CONNECT rejected: ${statusLine || "empty response"}`), socket);
        return;
      }

      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);

      const leftover = headerBuf.subarray(sepIdx + 4);
      if (leftover.length > 0) {
        socket.unshift(leftover);
      }

      if (!useTls) {
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(socket);
        return;
      }

      const tlsOptions = {
        socket,
        servername: net.isIP(targetHostBare) ? undefined : targetHostBare,
      };
      const tlsSocket = tls.connect(tlsOptions);
      activeSock = tlsSocket;

      const onTlsError = (err) =>
        fail(new Error(`TLS handshake over proxy failed: ${err.message}`), tlsSocket);
      const onTlsClose = () => fail(new Error("TLS socket closed during handshake"), tlsSocket);
      const onSecureConnect = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        tlsSocket.off("error", onTlsError);
        tlsSocket.off("close", onTlsClose);
        resolve(tlsSocket);
      };

      tlsSocket.once("error", onTlsError);
      tlsSocket.once("close", onTlsClose);
      tlsSocket.once("secureConnect", onSecureConnect);
    };

    socket.on("error", onError);
    socket.on("close", onClose);
    socket.on("data", onData);

    socket.once("connect", () => {
      const lines = [
        `CONNECT ${targetAuthority} HTTP/1.1`,
        `Host: ${targetAuthority}`,
      ];
      if (proxyUrl.username || proxyUrl.password) {
        const creds = `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`;
        lines.push(`Proxy-Authorization: Basic ${Buffer.from(creds, "utf8").toString("base64")}`);
      }
      lines.push("", "");
      socket.write(lines.join("\r\n"));
    });
  });
}

/**
 * Shared HTTP/HTTPS JSON request against the relay server.
 */
export async function relayHttpRequest({
  relayUrl,
  adminToken = "",
  proxy = "",
  method = "GET",
  apiPath = "",
  body = undefined,
  timeoutMs = 20_000,
  userAgent = "remote-mcp-assist/3.0.0",
}) {
  const baseUrl = new URL(String(relayUrl || "").trim().replace(/\/+$/, ""));
  if (baseUrl.protocol !== "http:" && baseUrl.protocol !== "https:") {
    throw new Error(`Unsupported relay URL protocol: ${baseUrl.protocol}`);
  }
  const cleanApiPath = String(apiPath || "").replace(/^\/+/, "");
  const targetUrl = new URL(cleanApiPath, `${baseUrl.origin}${baseUrl.pathname.replace(/\/+$/, "")}/`);
  const isHttps = targetUrl.protocol === "https:";
  const targetPort = targetUrl.port ? Number(targetUrl.port) : isHttps ? 443 : 80;
  const parsedProxy = parseProxyUrl(proxy);
  const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;

  const headers = {
    Accept: "application/json",
    "User-Agent": userAgent,
  };
  if (adminToken) {
    headers.Authorization = `Bearer ${adminToken}`;
  }
  if (payload !== null) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = String(payload.length);
  }

  const deadlineMs = Date.now() + timeoutMs;
  let preconnectedTlsSocket = null;

  if (parsedProxy && isHttps) {
    preconnectedTlsSocket = await openTunnelViaProxy(
      parsedProxy,
      targetUrl.hostname,
      targetPort,
      true,
      deadlineMs
    );
  }

  return new Promise((resolve, reject) => {
    const remainingMs = Math.max(1, deadlineMs - Date.now());
    let settled = false;
    let req = null;

    const finishError = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (req && !req.destroyed) req.destroy();
      if (preconnectedTlsSocket && !preconnectedTlsSocket.destroyed) {
        preconnectedTlsSocket.destroy();
      }
      reject(err);
    };

    const finishOk = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const timer = setTimeout(() => {
      finishError(
        new Error(`HTTP request to /${cleanApiPath} timed out after ${Math.round(timeoutMs / 1000)}s`)
      );
    }, remainingMs);

    const onResponse = (res) => {
      const chunks = [];
      let totalBytes = 0;

      res.on("data", (chunk) => {
        totalBytes += chunk.length;
        if (totalBytes > MAX_HTTP_RESPONSE_BYTES) {
          res.destroy();
          finishError(new Error(`Relay response exceeded ${MAX_HTTP_RESPONSE_BYTES} bytes`));
          return;
        }
        chunks.push(chunk);
      });

      res.on("end", () => {
        const rawText = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try {
          json = rawText ? JSON.parse(rawText) : null;
        } catch {
          json = null;
        }
        if (preconnectedTlsSocket && !preconnectedTlsSocket.destroyed) {
          preconnectedTlsSocket.end();
        }
        finishOk({
          status: res.statusCode || 0,
          headers: res.headers,
          text: rawText,
          json,
        });
      });

      res.on("error", (err) => finishError(new Error(`Response read error: ${err.message}`)));
    };

    try {
      if (parsedProxy && isHttps) {
        req = http.request(
          {
            method,
            host: stripBrackets(targetUrl.hostname),
            port: targetPort,
            path: `${targetUrl.pathname}${targetUrl.search}`,
            headers: {
              ...headers,
              Host: targetUrl.host,
              Connection: "close",
            },
            createConnection: () => preconnectedTlsSocket,
          },
          onResponse
        );
      } else if (parsedProxy && !isHttps) {
        const proxyHeaders = {
          ...headers,
          Host: targetUrl.host,
        };
        if (parsedProxy.username || parsedProxy.password) {
          const creds = `${decodeURIComponent(parsedProxy.username)}:${decodeURIComponent(parsedProxy.password)}`;
          proxyHeaders["Proxy-Authorization"] = `Basic ${Buffer.from(creds, "utf8").toString("base64")}`;
        }
        req = http.request(
          {
            method,
            host: stripBrackets(parsedProxy.hostname),
            port: parsedProxy.port ? Number(parsedProxy.port) : 80,
            path: targetUrl.href,
            headers: proxyHeaders,
            agent: false,
          },
          onResponse
        );
      } else {
        const mod = isHttps ? https : http;
        req = mod.request(
          {
            method,
            hostname: stripBrackets(targetUrl.hostname),
            port: targetPort,
            path: `${targetUrl.pathname}${targetUrl.search}`,
            headers,
          },
          onResponse
        );
      }
    } catch (err) {
      finishError(new Error(`Failed to initiate HTTP request: ${err.message}`));
      return;
    }

    req.on("error", (err) => {
      finishError(new Error(`Network error contacting relay: ${err.message}`));
    });

    if (payload !== null) {
      req.write(payload);
    }
    req.end();
  });
}

function encodeClientFrame(opcode, payload = Buffer.alloc(0), fin = true) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const len = data.length;
  let headerLen = 2;
  if (len >= 126 && len <= 65535) {
    headerLen = 4;
  } else if (len > 65535) {
    headerLen = 10;
  }

  const maskKey = crypto.randomBytes(4);
  const frame = Buffer.allocUnsafe(headerLen + 4 + len);
  frame[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);

  if (len < 126) {
    frame[1] = 0x80 | len;
  } else if (len <= 65535) {
    frame[1] = 0x80 | 126;
    frame.writeUInt16BE(len, 2);
  } else {
    frame[1] = 0x80 | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
  }

  maskKey.copy(frame, headerLen);
  const bodyOffset = headerLen + 4;
  for (let i = 0; i < len; i++) {
    frame[bodyOffset + i] = data[i] ^ maskKey[i & 3];
  }
  return frame;
}

function buildAdminWsUrl(relayUrl) {
  const parsed = new URL(String(relayUrl || "").trim().replace(/\/+$/, ""));
  if (parsed.protocol === "https:") {
    parsed.protocol = "wss:";
  } else if (parsed.protocol === "http:") {
    parsed.protocol = "ws:";
  } else if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error(`Unsupported WebSocket relay URL protocol: ${parsed.protocol}`);
  }
  const basePath = parsed.pathname.replace(/\/+$/, "");
  parsed.pathname = `${basePath}/ws/admin`;
  parsed.search = "";
  return parsed;
}

function openDirectSocket(targetUrl, useTls, deadlineMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("WebSocket connect aborted"));
      return;
    }
    const remaining = Math.max(1, deadlineMs - Date.now());
    const port = targetUrl.port ? Number(targetUrl.port) : useTls ? 443 : 80;
    const hostBare = stripBrackets(targetUrl.hostname);
    let settled = false;

    const onAbort = () => {
      fail(new Error("WebSocket connect aborted"), sock);
    };
    const fail = (err, s) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      if (s && !s.destroyed) s.destroy();
      reject(err);
    };

    const sock = useTls
      ? tls.connect({
          host: hostBare,
          port,
          servername: net.isIP(hostBare) ? undefined : hostBare,
        })
      : net.connect({ host: hostBare, port });

    signal?.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      fail(new Error(`WebSocket connection to ${targetUrl.host} timed out`), sock);
    }, remaining);

    const onReady = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      sock.off("error", onError);
      sock.off("close", onClose);
      resolve(sock);
    };
    const onError = (err) => fail(new Error(`WebSocket connect error: ${err.message}`), sock);
    const onClose = () => fail(new Error("WebSocket socket closed before handshake"), sock);

    sock.once(useTls ? "secureConnect" : "connect", onReady);
    sock.once("error", onError);
    sock.once("close", onClose);
  });
}

function performWsHandshake(socket, wsUrl, headers, deadlineMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      if (!socket.destroyed) socket.destroy();
      reject(new Error("WebSocket handshake aborted"));
      return;
    }
    const remaining = Math.max(1, deadlineMs - Date.now());
    const wsKey = crypto.randomBytes(16).toString("base64");
    const expectedAccept = crypto
      .createHash("sha1")
      .update(`${wsKey}${WS_GUID}`)
      .digest("base64");

    let settled = false;
    let buf = Buffer.alloc(0);

    const onAbort = () => {
      fail(new Error("WebSocket handshake aborted"));
    };

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (!socket.destroyed) socket.destroy();
      reject(err);
    };

    signal?.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      fail(new Error("WebSocket upgrade handshake timed out"));
    }, remaining);

    const onError = (err) => fail(new Error(`WebSocket handshake error: ${err.message}`));
    const onClose = () => fail(new Error("WebSocket closed during upgrade handshake"));

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 65536) {
        fail(new Error("WebSocket upgrade response headers exceeded 64 KiB"));
        return;
      }
      const sepIdx = buf.indexOf("\r\n\r\n");
      if (sepIdx === -1) return;

      const headerBlock = buf.subarray(0, sepIdx).toString("latin1");
      const leftover = buf.subarray(sepIdx + 4);
      const lines = headerBlock.split("\r\n");
      const statusLine = lines[0] || "";
      const m = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
      const statusCode = m ? Number(m[1]) : 0;

      if (statusCode !== 101) {
        const err = new Error(
          statusCode === 401
            ? "WebSocket authentication failed (HTTP 401): verify admin token."
            : `WebSocket upgrade rejected (HTTP ${statusCode || "invalid"}): ${statusLine}`
        );
        err.statusCode = statusCode;
        fail(err);
        return;
      }

      const respHeaders = {};
      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(":");
        if (idx > 0) {
          const k = lines[i].slice(0, idx).trim().toLowerCase();
          const v = lines[i].slice(idx + 1).trim();
          respHeaders[k] = v;
        }
      }

      if (respHeaders["sec-websocket-accept"] !== expectedAccept) {
        fail(new Error("WebSocket Sec-WebSocket-Accept mismatch"));
        return;
      }

      settled = true;
      cleanup();
      resolve({ leftover, headers: respHeaders });
    };

    socket.on("data", onData);
    socket.once("error", onError);
    socket.once("close", onClose);

    const reqLines = [
      `GET ${wsUrl.pathname}${wsUrl.search} HTTP/1.1`,
      `Host: ${wsUrl.host}`,
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Key: ${wsKey}`,
      "Sec-WebSocket-Version: 13",
    ];
    for (const [k, v] of Object.entries(headers || {})) {
      if (v !== undefined && v !== null && String(v).length > 0) {
        reqLines.push(`${k}: ${v}`);
      }
    }
    reqLines.push("", "");
    socket.write(reqLines.join("\r\n"));
  });
}

/**
 * Low-level single-connection RFC 6455 WebSocket helper.
 * Exported for testing and reuse.
 */
export function openRawWebSocket(
  wsUrlString,
  {
    headers = {},
    proxy = "",
    connectTimeoutMs = 15_000,
    pingIntervalMs = 25_000,
    onOpen,
    onText,
    onClose,
    onError,
  } = {}
) {
  let wsUrl;
  let parsedProxy;
  try {
    wsUrl = new URL(wsUrlString);
    if (wsUrl.protocol !== "ws:" && wsUrl.protocol !== "wss:") {
      throw new Error(`Unsupported WS URL protocol: ${wsUrl.protocol}`);
    }
    parsedProxy = parseProxyUrl(proxy);
  } catch (err) {
    queueMicrotask(() => {
      onError?.(err);
      onClose?.({ code: 1006, reason: err.message });
    });
    return {
      sendText() {},
      sendPing() {},
      close() {},
    };
  }

  let closed = false;
  let closeSent = false;
  let socket = null;
  let pingTimer = null;
  const abortController = new AbortController();

  let recvBuf = Buffer.alloc(0);
  let fragOpcode = null;
  let fragChunks = [];
  let fragSize = 0;

  const safeWrite = (buf) => {
    if (!socket || socket.destroyed || !socket.writable) return;
    try {
      socket.write(buf);
    } catch {
      // ignore write race on closing socket
    }
  };

  const stopTimers = () => {
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
  };

  const sendCloseFrame = (code = 1000, reason = "") => {
    if (closeSent || !socket || socket.destroyed) return;
    closeSent = true;
    const reasonBuf = Buffer.from(String(reason || ""), "utf8").subarray(0, 123);
    const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
    payload.writeUInt16BE(code, 0);
    reasonBuf.copy(payload, 2);
    safeWrite(encodeClientFrame(OP_CLOSE, payload, true));
  };

  const emitError = (err) => {
    if (closed) return;
    onError?.(err);
  };

  const emitClose = (code = 1006, reason = "") => {
    if (closed) return;
    closed = true;
    stopTimers();
    if (socket && !socket.destroyed) {
      socket.destroy();
    }
    onClose?.({ code, reason });
  };

  const processIncomingBuffer = () => {
    while (!closed && recvBuf.length >= 2) {
      const b1 = recvBuf[0];
      const b2 = recvBuf[1];
      const fin = (b1 & 0x80) !== 0;
      const opcode = b1 & 0x0f;
      const masked = (b2 & 0x80) !== 0;
      let length = b2 & 0x7f;
      let offset = 2;

      if (length === 126) {
        if (recvBuf.length < 4) return;
        length = recvBuf.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (recvBuf.length < 10) return;
        const bigLen = recvBuf.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_WS_MESSAGE_BYTES)) {
          sendCloseFrame(1009, "frame too large");
          emitError(new Error("WebSocket frame exceeds maximum allowed size"));
          emitClose(1009, "frame too large");
          return;
        }
        length = Number(bigLen);
        offset = 10;
      }

      if (length > MAX_WS_MESSAGE_BYTES) {
        sendCloseFrame(1009, "frame too large");
        emitError(new Error("WebSocket frame exceeds maximum allowed size"));
        emitClose(1009, "frame too large");
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (recvBuf.length < offset + maskLen + length) {
        return;
      }

      let payload;
      if (masked) {
        const maskKey = recvBuf.subarray(offset, offset + 4);
        const raw = recvBuf.subarray(offset + 4, offset + 4 + length);
        payload = Buffer.allocUnsafe(length);
        for (let i = 0; i < length; i++) {
          payload[i] = raw[i] ^ maskKey[i & 3];
        }
      } else {
        payload = Buffer.from(recvBuf.subarray(offset, offset + length));
      }

      recvBuf = recvBuf.subarray(offset + maskLen + length);

      // Control frames (may be interleaved between fragmented data frames)
      if (opcode === OP_PING) {
        safeWrite(encodeClientFrame(OP_PONG, payload, true));
        continue;
      }
      if (opcode === OP_PONG) {
        continue;
      }
      if (opcode === OP_CLOSE) {
        let closeCode = 1000;
        let closeReason = "";
        if (payload.length >= 2) {
          closeCode = payload.readUInt16BE(0);
          closeReason = payload.subarray(2).toString("utf8");
        }
        sendCloseFrame(closeCode, "");
        emitClose(closeCode, closeReason);
        return;
      }

      // Data frames (supports fragmented text frames)
      if (opcode === OP_TEXT || opcode === OP_BINARY) {
        if (fragOpcode !== null) {
          sendCloseFrame(1002, "interleaved data frame");
          emitError(new Error("WebSocket protocol error: interleaved data frame"));
          emitClose(1002, "interleaved data frame");
          return;
        }
        if (fin) {
          if (opcode === OP_TEXT) {
            onText?.(payload.toString("utf8"));
          }
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
          fragSize = payload.length;
        }
      } else if (opcode === OP_CONTINUATION) {
        if (fragOpcode === null) {
          sendCloseFrame(1002, "unexpected continuation frame");
          emitError(new Error("WebSocket protocol error: unexpected continuation frame"));
          emitClose(1002, "unexpected continuation frame");
          return;
        }
        fragSize += payload.length;
        if (fragSize > MAX_WS_MESSAGE_BYTES) {
          sendCloseFrame(1009, "message too large");
          emitError(new Error("Reassembled WebSocket message exceeded max size"));
          emitClose(1009, "message too large");
          return;
        }
        fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(fragChunks);
          const resolvedOp = fragOpcode;
          fragOpcode = null;
          fragChunks = [];
          fragSize = 0;
          if (resolvedOp === OP_TEXT) {
            onText?.(full.toString("utf8"));
          }
        }
      }
    }
  };

  (async () => {
    const deadlineMs = Date.now() + connectTimeoutMs;
    const useTls = wsUrl.protocol === "wss:";
    const targetPort = wsUrl.port ? Number(wsUrl.port) : useTls ? 443 : 80;
    try {
      socket = parsedProxy
        ? await openTunnelViaProxy(
            parsedProxy,
            wsUrl.hostname,
            targetPort,
            useTls,
            deadlineMs,
            abortController.signal
          )
        : await openDirectSocket(wsUrl, useTls, deadlineMs, abortController.signal);

      if (closed) {
        socket.destroy();
        return;
      }

      const { leftover } = await performWsHandshake(
        socket,
        wsUrl,
        headers,
        deadlineMs,
        abortController.signal
      );

      if (closed) {
        socket.destroy();
        return;
      }

      socket.on("data", (chunk) => {
        if (closed) return;
        recvBuf = recvBuf.length > 0 ? Buffer.concat([recvBuf, chunk]) : chunk;
        processIncomingBuffer();
      });

      socket.on("error", (err) => {
        emitError(err);
      });

      socket.on("close", () => {
        emitClose(1006, "socket closed");
      });

      if (pingIntervalMs > 0) {
        pingTimer = setInterval(() => {
          if (!closed && socket && !socket.destroyed) {
            safeWrite(encodeClientFrame(OP_PING, Buffer.from("ka"), true));
          }
        }, pingIntervalMs);
      }

      onOpen?.();

      if (leftover && leftover.length > 0) {
        recvBuf = leftover;
        processIncomingBuffer();
      }
    } catch (err) {
      if (closed) return;
      emitError(err);
      emitClose(err?.statusCode === 401 ? 4001 : 1006, err.message);
    }
  })();

  return {
    sendText(text) {
      if (closed) return;
      safeWrite(encodeClientFrame(OP_TEXT, Buffer.from(String(text), "utf8"), true));
    },
    sendPing(payload = "ka") {
      if (closed) return;
      safeWrite(encodeClientFrame(OP_PING, Buffer.from(payload), true));
    },
    close(code = 1000, reason = "") {
      if (closed) return;
      closed = true;
      abortController.abort();
      stopTimers();
      if (socket && !socket.destroyed) {
        sendCloseFrame(code, reason);
        socket.end();
        setTimeout(() => {
          if (socket && !socket.destroyed) socket.destroy();
        }, 150).unref?.();
      }
    },
  };
}

/**
 * Connect to relay `/ws/admin` with Bearer token authentication.
 * Returns `{ close() }`.
 */
export function connectAdminWs(
  relayUrl,
  adminToken,
  {
    proxy = "",
    onEvent,
    onStatus,
    onError,
    reconnect = true,
    reconnectBaseMs = 1500,
    reconnectMaxMs = 15_000,
    connectTimeoutMs = 15_000,
    pingIntervalMs = 25_000,
  } = {}
) {
  let wsUrl;
  try {
    wsUrl = buildAdminWsUrl(relayUrl);
  } catch (err) {
    queueMicrotask(() => {
      onError?.(err);
      onStatus?.("error", { error: err.message });
    });
    return { close() {} };
  }

  let closedByCaller = false;
  let currentWs = null;
  let reconnectTimer = null;
  let attempt = 0;
  let fatalAuthError = false;

  const connectOnce = () => {
    if (closedByCaller || fatalAuthError) return;
    onStatus?.(attempt === 0 ? "connecting" : "reconnecting", { attempt });

    currentWs = openRawWebSocket(wsUrl.href, {
      headers: {
        Authorization: `Bearer ${adminToken}`,
        "User-Agent": "remote-mcp-assist/3.0.0",
      },
      proxy,
      connectTimeoutMs,
      pingIntervalMs,
      onOpen: () => {
        if (closedByCaller) return;
        attempt = 0;
        onStatus?.("connected");
      },
      onText: (text) => {
        if (closedByCaller) return;
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch {
          return;
        }
        if (parsed && typeof parsed === "object") {
          onEvent?.(parsed);
        }
      },
      onError: (err) => {
        if (closedByCaller) return;
        if (err && err.statusCode === 401) {
          fatalAuthError = true;
        }
        onError?.(err);
      },
      onClose: (info) => {
        currentWs = null;
        if (closedByCaller) return;
        if (fatalAuthError || info?.code === 4001) {
          onStatus?.("error", { reason: info?.reason || "unauthorized" });
          return;
        }
        if (!reconnect) {
          onStatus?.("disconnected", info);
          return;
        }
        attempt += 1;
        const delayMs = Math.min(reconnectMaxMs, Math.round(reconnectBaseMs * Math.pow(1.6, attempt - 1)));
        onStatus?.("reconnecting", { attempt, delayMs, reason: info?.reason || "" });
        reconnectTimer = setTimeout(() => {
          reconnectTimer = null;
          connectOnce();
        }, delayMs);
      },
    });
  };

  connectOnce();

  return {
    close() {
      if (closedByCaller) return;
      closedByCaller = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (currentWs) {
        currentWs.close(1000, "client closing");
        currentWs = null;
      }
    },
  };
}

function pickLatestOnlineSession(sessions) {
  if (!Array.isArray(sessions) || sessions.length === 0) return null;
  const online = sessions.filter((s) => s && (!s.status || s.status === "online"));
  if (online.length === 0) return null;
  let best = online[online.length - 1];
  let bestTs = Date.parse(best?.connected_at || "");
  for (let i = online.length - 2; i >= 0; i--) {
    const ts = Date.parse(online[i]?.connected_at || "");
    if (!Number.isNaN(ts) && (Number.isNaN(bestTs) || ts > bestTs)) {
      bestTs = ts;
      best = online[i];
    }
  }
  return best;
}

/**
 * Wait over `/ws/admin` for a remote peer to be online.
 * Resolves immediately if initial snapshot already contains an online session,
 * or upon receiving `agent_connected` / `agent_reconnected`.
 */
export function waitForAgentConnection(
  relayUrl,
  adminToken,
  { proxy = "", timeoutSec = 120 } = {}
) {
  const clampedTimeoutSec = Math.max(1, Math.min(600, Number(timeoutSec) || 120));

  return new Promise((resolve) => {
    let settled = false;
    let openedOnce = false;
    let handle = null;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (handle) {
        handle.close();
        handle = null;
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({
        connected: false,
        timedOut: true,
        session: null,
        error: null,
      });
    }, clampedTimeoutSec * 1000);

    handle = connectAdminWs(relayUrl, adminToken, {
      proxy,
      reconnect: true,
      reconnectBaseMs: 1000,
      reconnectMaxMs: 5000,
      connectTimeoutMs: Math.min(15_000, clampedTimeoutSec * 1000),
      onStatus: (status) => {
        if (status === "connected") {
          openedOnce = true;
        }
      },
      onEvent: (evt) => {
        if (evt.type === "snapshot") {
          const online = pickLatestOnlineSession(evt.sessions);
          if (online) {
            finish({
              connected: true,
              timedOut: false,
              session: online,
              error: null,
            });
          }
          return;
        }
        if (evt.type === "agent_connected" || evt.type === "agent_reconnected") {
          const session = evt.session || {
            code: evt.code ?? "",
            hostname: evt.hostname ?? "",
            os: evt.os ?? "",
            arch: evt.arch ?? "",
            user: evt.user ?? "",
            cwd: evt.cwd ?? "",
            connected_at: evt.connected_at ?? new Date().toISOString(),
            status: "online",
          };
          finish({
            connected: true,
            timedOut: false,
            session,
            error: null,
          });
        }
      },
      onError: (err) => {
        if (err && err.statusCode === 401) {
          finish({
            connected: false,
            timedOut: false,
            session: null,
            error: err.message,
          });
          return;
        }
        // Fail fast if initial connection cannot reach the relay at all
        if (!openedOnce) {
          finish({
            connected: false,
            timedOut: false,
            session: null,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      },
    });
  });
}
