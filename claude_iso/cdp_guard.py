"""Chromium 原生 CDP 引擎级时区/语言覆写守护（纯标准库 RFC 6455，严禁发送 Runtime.enable）。"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def cdp_client_port_range(cdp_port: int) -> tuple[int, int]:
    """为每个账号计算专属 32 端口本地 CDP 客户端源端口段（避开 Windows 50000-50059 保留段，兼容 Sandboxie WFP 对端校验）。"""
    base = 51000 + ((int(cdp_port) % 250) * 40)
    return base, base + 31


def _connect_with_source_pool(
    host: str,
    port: int,
    src_range: tuple[int, int] | None = None,
    timeout: float = 2.0,
    start_offset: int = 0,
) -> socket.socket:
    """连接本地 CDP 端口；当提供源端口段时绑定专属源端口，使 Sandboxie WFP 精确放行而不放宽防火墙。"""
    if not src_range:
        return socket.create_connection((host, port), timeout=timeout)

    start_p, end_p = src_range
    span = max(1, end_p - start_p + 1)
    last_bind_err: OSError | None = None
    for idx in range(span):
        src_port = start_p + ((start_offset + idx) % span)
        try:
            return socket.create_connection(
                (host, port),
                timeout=timeout,
                source_address=("127.0.0.1", src_port),
            )
        except OSError as exc:
            # 本地源端口处于 TIME_WAIT (10048) 或被系统保留 (10013) 时顺延下一个源端口
            winerr = getattr(exc, "winerror", None)
            errno_v = getattr(exc, "errno", None)
            if winerr in (10048, 10013) or errno_v in (13, 48, 98, 10048, 10013):
                last_bind_err = exc
                continue
            raise
    if last_bind_err is not None:
        return socket.create_connection((host, port), timeout=timeout)
    raise OSError("无法分配本地 CDP 客户端源端口")


def normalize_cdp_locale(language_or_locale: str) -> str:
    """将语言或系统 Locale 规范化为 BCP-47 浏览器区域标签（例如 en_US.UTF-8 -> en-US）。"""
    raw = str(language_or_locale or "en-US").strip()
    if "." in raw:
        raw = raw.split(".", 1)[0]
    raw = raw.replace("_", "-")
    return raw or "en-US"


def build_emulation_commands(
    timezone: str,
    locale: str,
    session_id: str | None = None,
    base_id: int = 1,
) -> list[dict[str, Any]]:
    """构造 CDP Emulation 时区与语言覆写指令（严禁使用 Runtime.enable 避免反爬特征）。"""
    clean_locale = normalize_cdp_locale(locale)
    cmds: list[dict[str, Any]] = [
        {
            "id": base_id,
            "method": "Emulation.setTimezoneOverride",
            "params": {"timezoneId": timezone.strip() or "America/Los_Angeles"},
        },
        {
            "id": base_id + 1,
            "method": "Emulation.setLocaleOverride",
            "params": {"locale": clean_locale},
        },
    ]
    if session_id:
        for item in cmds:
            item["sessionId"] = session_id
    return cmds


def _build_ws_client_frame(payload_text: str, opcode: int = 0x1) -> bytes:
    """按 RFC 6455 构造带随机 4 字节 Mask 的客户端 WebSocket 帧。"""
    payload = payload_text.encode("utf-8")
    length = len(payload)
    mask_key = os.urandom(4)

    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)

    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    chunks = bytearray()
    while len(chunks) < n:
        try:
            data = sock.recv(n - len(chunks))
        except (TimeoutError, socket.timeout):
            # 空闲等待下一帧时把超时抛给 _run_loop 继续保活，绝不能当作断线退出（断线会撤销 Chromium 时区覆写）
            if not chunks:
                raise
            continue
        except OSError:
            return None
        if not data:
            return None
        chunks.extend(data)
    return bytes(chunks)


def _read_ws_frame(sock: socket.socket) -> tuple[int, bytes] | None:
    """读取并解码单个 WebSocket 帧，返回 (opcode, payload)。"""
    first2 = _recv_exact(sock, 2)
    if not first2:
        return None
    b1, b2 = first2[0], first2[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F

    if length == 126:
        ext = _recv_exact(sock, 2)
        if not ext:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(sock, 8)
        if not ext:
            return None
        length = struct.unpack("!Q", ext)[0]

    mask_key = _recv_exact(sock, 4) if masked else b""
    if masked and len(mask_key) != 4:
        return None

    payload = _recv_exact(sock, length) if length > 0 else b""
    if payload is None:
        return None

    if masked and length > 0:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def _fetch_cdp_json(
    port: int,
    path: str,
    timeout: float = 0.8,
    src_range: tuple[int, int] | None = None,
    src_offset: int = 0,
) -> Any:
    """强制直连 127.0.0.1 调试端口（绝不走系统或环境代理，并绑定 WFP 放行的本地源端口）。"""
    sock: socket.socket | None = None
    try:
        sock = _connect_with_source_pool(
            "127.0.0.1",
            int(port),
            src_range=src_range,
            timeout=timeout,
            start_offset=src_offset,
        )
        sock.settimeout(timeout)
        req_raw = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{int(port)}\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req_raw)
        resp = http.client.HTTPResponse(sock)
        resp.begin()
        if resp.status != 200:
            return None
        body = resp.read().decode("utf-8", errors="replace").strip()
        # 短连接读完响应后立即释放本地源端口，避免 Windows 残留 120s TIME_WAIT
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
        except OSError:
            pass
        return json.loads(body) if body else None
    except (OSError, TimeoutError, http.client.HTTPException, json.JSONDecodeError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _ws_handshake(
    ws_url: str,
    timeout: float = 3.0,
    src_range: tuple[int, int] | None = None,
    src_offset: int = 0,
) -> socket.socket:
    parsed = urllib.parse.urlparse(ws_url)
    host = parsed.hostname or "127.0.0.1"
    port = int(parsed.port or 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    sock = _connect_with_source_pool(
        host,
        port,
        src_range=src_range,
        timeout=timeout,
        start_offset=src_offset,
    )
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        "",
        "",
    ]
    sock.sendall("\r\n".join(req_lines).encode("ascii"))

    buf = bytearray()
    # 逐字节读完 HTTP 101 响应头，避免把同 TCP 包中紧随其后的首帧 WebSocket 负载吞掉
    while not buf.endswith(b"\r\n\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            sock.close()
            raise OSError("CDP WebSocket 握手响应为空")
        buf.extend(chunk)
        if len(buf) > 32768:
            sock.close()
            raise OSError("CDP WebSocket 握手响应过长")

    header_raw = bytes(buf[:-4]).decode("latin-1", errors="replace")
    status_line = header_raw.splitlines()[0] if header_raw else ""
    if "101" not in status_line:
        sock.close()
        raise OSError(f"CDP WebSocket 握手失败: {status_line}")

    expected_accept = base64.b64encode(
        hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    if expected_accept not in header_raw:
        sock.close()
        raise OSError("CDP WebSocket Sec-WebSocket-Accept 校验不通过")
    return sock


class CdpTimezoneGuard:
    """保持 browser-level CDP 长连接，持续向新建页面/标签注入原生时区与语言，并在覆写确认后执行延迟导航。"""

    def __init__(
        self,
        account_id: str,
        cdp_port: int,
        timezone: str,
        locale: str,
        deferred_url: str | None = None,
    ) -> None:
        self.account_id = account_id
        self.cdp_port = int(cdp_port)
        self.timezone = timezone.strip() or "America/Los_Angeles"
        self.locale = normalize_cdp_locale(locale)
        self._pending_url: str | None = (deferred_url or "").strip() or None
        self._src_range = cdp_client_port_range(self.cdp_port)
        self._src_cursor = 0

        self._stop_evt = threading.Event()
        self._lock = threading.Lock()
        self._cmd_id = 1
        self._sock: socket.socket | None = None
        self.connected = False
        self.applied_sessions: set[str] = set()
        self.navigated_urls: list[str] = []
        self.last_error: str | None = None
        self._cmd_methods: dict[int, str] = {}
        self._attach_cmd_targets: dict[int, tuple[str, str]] = {}
        self._tz_cmd_targets: dict[int, tuple[str, str, str]] = {}
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f"cdp-tz-{account_id}",
            daemon=True,
        )

    def queue_navigation(self, url: str | None) -> None:
        cleaned = (url or "").strip()
        if not cleaned:
            return
        with self._lock:
            self._pending_url = cleaned

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_evt.set()
        with self._lock:
            sock = self._sock
            self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=1.5)

    def status(self) -> dict[str, Any]:
        return {
            "active": not self._stop_evt.is_set() and self._thread.is_alive(),
            "connected": self.connected,
            "cdp_port": self.cdp_port,
            "timezone": self.timezone,
            "locale": self.locale,
            "applied_count": len(self.applied_sessions),
            "last_error": self.last_error,
        }

    def _next_id(self) -> int:
        with self._lock:
            cur = self._cmd_id
            self._cmd_id += 1
            return cur

    def _send_frame(self, sock: socket.socket, payload_text: str, opcode: int = 0x1) -> None:
        frame = _build_ws_client_frame(payload_text, opcode=opcode)
        with self._lock:
            sock.sendall(frame)

    def _send_cmd(self, sock: socket.socket, method: str, params: dict[str, Any], session_id: str | None = None) -> int:
        cid = self._next_id()
        msg: dict[str, Any] = {"id": cid, "method": method, "params": params}
        if session_id:
            msg["sessionId"] = session_id
        self._cmd_methods[cid] = method
        self._send_frame(sock, json.dumps(msg))
        return cid

    def _apply_to_session(
        self,
        sock: socket.socket,
        session_id: str | None,
        *,
        target_type: str = "page",
        target_url: str = "",
    ) -> None:
        key = session_id or "__browser__"
        if session_id and session_id in self.applied_sessions:
            return
        for cmd in build_emulation_commands(
            self.timezone,
            self.locale,
            session_id=session_id,
            base_id=self._next_id(),
        ):
            cid = int(cmd["id"])
            with self._lock:
                if cid >= self._cmd_id:
                    self._cmd_id = cid + 1
            method = str(cmd.get("method") or "")
            self._cmd_methods[cid] = method
            if method == "Emulation.setTimezoneOverride" and session_id:
                self._tz_cmd_targets[cid] = (session_id, target_type, target_url)
            self._send_frame(sock, json.dumps(cmd))
        self.applied_sessions.add(key)

    def _wait_browser_ws_url(self, max_wait_sec: float = 15.0) -> str | None:
        deadline = time.monotonic() + max_wait_sec
        while not self._stop_evt.is_set() and time.monotonic() < deadline:
            ver = _fetch_cdp_json(
                self.cdp_port,
                "/json/version",
                timeout=0.7,
                src_range=self._src_range,
                src_offset=self._src_cursor,
            )
            self._src_cursor += 1
            if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"):
                return str(ver["webSocketDebuggerUrl"])
            self._stop_evt.wait(0.12)
        return None

    def _handle_cdp_event(self, sock: socket.socket, event: dict[str, Any], get_targets_id: int) -> None:
        eid = event.get("id")
        if isinstance(eid, int) and "error" in event:
            method = self._cmd_methods.pop(eid, "CDP")
            self._tz_cmd_targets.pop(eid, None)
            self._attach_cmd_targets.pop(eid, None)
            err = event.get("error")
            err_msg = err.get("message") if isinstance(err, dict) else str(err)
            self.last_error = f"{method}: {err_msg}"
            return

        if isinstance(eid, int):
            self._cmd_methods.pop(eid, None)
            if eid in self._tz_cmd_targets:
                sess, ttype, turl = self._tz_cmd_targets.pop(eid)
                turl_low = turl.strip().lower()
                if ttype == "page" and (not turl_low or turl_low.startswith("about:blank")):
                    with self._lock:
                        go_url = self._pending_url
                        if go_url:
                            self._pending_url = None
                    if go_url:
                        self._send_cmd(sock, "Page.navigate", {"url": go_url}, session_id=sess)
                        self.navigated_urls.append(go_url)

        if event.get("method") == "Target.attachedToTarget":
            params = event.get("params") or {}
            sess = params.get("sessionId")
            tinfo = params.get("targetInfo") or {}
            ttype = str(tinfo.get("type") or "page")
            turl = str(tinfo.get("url") or "")
            if isinstance(sess, str) and sess:
                self._apply_to_session(sock, sess, target_type=ttype, target_url=turl)
        elif eid == get_targets_id:
            infos = (event.get("result") or {}).get("targetInfos") or []
            for info in infos:
                if not isinstance(info, dict):
                    continue
                tid = info.get("targetId")
                ttype = str(info.get("type") or "")
                turl = str(info.get("url") or "")
                if isinstance(tid, str) and ttype in ("page", "iframe", "worker", "service_worker"):
                    aid = self._send_cmd(
                        sock,
                        "Target.attachToTarget",
                        {"targetId": tid, "flatten": True},
                    )
                    self._attach_cmd_targets[aid] = (ttype, turl)
        else:
            res_obj = event.get("result")
            if isinstance(res_obj, dict):
                sess = res_obj.get("sessionId")
                if isinstance(sess, str) and sess:
                    ttype, turl = self._attach_cmd_targets.pop(eid, ("page", "")) if isinstance(eid, int) else ("page", "")
                    self._apply_to_session(sock, sess, target_type=ttype, target_url=turl)

    def _run_loop(self) -> None:
        # 首次启动等待最长 15s；若中途 WebSocket 意外断开但浏览器 CDP 仍存活，按指数退避自动重连
        retry_delays = (0.4, 0.8, 1.5, 2.5, 4.0)
        attempt = 0
        had_connected = False

        while not self._stop_evt.is_set():
            wait_sec = 15.0 if not had_connected else 3.0
            ws_url = self._wait_browser_ws_url(max_wait_sec=wait_sec)
            if not ws_url or self._stop_evt.is_set():
                if not self._stop_evt.is_set() and not had_connected:
                    self.last_error = f"127.0.0.1:{self.cdp_port} CDP 端口未就绪"
                return

            sock: socket.socket | None = None
            try:
                sock = _ws_handshake(
                    ws_url,
                    timeout=3.0,
                    src_range=self._src_range,
                    src_offset=self._src_cursor,
                )
                self._src_cursor += 1
                sock.settimeout(1.5)
                with self._lock:
                    self._sock = sock
                self.connected = True
                had_connected = True
                attempt = 0
                self.last_error = None
                self.applied_sessions.clear()

                # 启用扁平化自动附着并枚举现有页面/Worker，绝不发送 Runtime.enable
                self._send_cmd(
                    sock,
                    "Target.setAutoAttach",
                    {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
                )
                get_targets_id = self._send_cmd(sock, "Target.getTargets", {})

                while not self._stop_evt.is_set():
                    try:
                        frame = _read_ws_frame(sock)
                    except (TimeoutError, socket.timeout):
                        continue
                    if frame is None:
                        break
                    opcode, payload = frame
                    if opcode == 0x8:
                        break
                    if opcode == 0x9:
                        # 回复 Pong
                        self._send_frame(sock, payload.decode("utf-8", errors="ignore"), opcode=0xA)
                        continue
                    if opcode != 0x1:
                        continue

                    try:
                        event = json.loads(payload.decode("utf-8", errors="replace"))
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict):
                        self._handle_cdp_event(sock, event, get_targets_id)
            except Exception as exc:  # noqa: BLE001
                if not self._stop_evt.is_set():
                    self.last_error = str(exc)
            finally:
                self.connected = False
                with self._lock:
                    self._sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

            if self._stop_evt.is_set() or attempt >= len(retry_delays):
                return
            delay = retry_delays[attempt]
            attempt += 1
            self._stop_evt.wait(delay)


_GUARDS_LOCK = threading.Lock()
_GUARDS: dict[str, CdpTimezoneGuard] = {}


def start_cdp_timezone_guard(
    account_id: str,
    cdp_port: int,
    timezone: str,
    locale: str,
    deferred_url: str | None = None,
) -> dict[str, Any]:
    """启动或复用指定账号的 CDP 时区/语言守护线程（参数不变且存活时无缝复用，避免新开标签时断连空窗）。"""
    tz_clean = timezone.strip() or "America/Los_Angeles"
    loc_clean = normalize_cdp_locale(locale)
    with _GUARDS_LOCK:
        existing = _GUARDS.get(account_id)
        if (
            existing is not None
            and not existing._stop_evt.is_set()
            and existing._thread.is_alive()
            and existing.cdp_port == int(cdp_port)
            and existing.timezone == tz_clean
            and existing.locale == loc_clean
        ):
            if deferred_url:
                existing.queue_navigation(deferred_url)
            return existing.status()
        old = _GUARDS.pop(account_id, None)
    if old is not None:
        old.stop()

    guard = CdpTimezoneGuard(
        account_id,
        cdp_port,
        tz_clean,
        loc_clean,
        deferred_url=deferred_url,
    )
    with _GUARDS_LOCK:
        _GUARDS[account_id] = guard
    guard.start()
    return guard.status()


def start_detached_cdp_guard(
    account_id: str,
    cdp_port: int,
    timezone: str,
    locale: str,
    deferred_url: str | None = None,
) -> int | None:
    """以脱离父进程生命周期的独立后台进程启动 CDP 时区守护（供 CLI 模式退出后持续维持时区覆写）。"""
    if getattr(sys, "frozen", False):
        start_cdp_timezone_guard(
            account_id=account_id,
            cdp_port=cdp_port,
            timezone=timezone,
            locale=locale,
            deferred_url=deferred_url,
        )
        return None
    cmd = [
        sys.executable,
        "-m",
        "claude_iso.cdp_guard",
        "--account",
        str(account_id),
        "--cdp-port",
        str(int(cdp_port)),
        "--timezone",
        timezone.strip() or "America/Los_Angeles",
        "--locale",
        normalize_cdp_locale(locale),
    ]
    if deferred_url and deferred_url.strip():
        cmd.extend(["--deferred-url", deferred_url.strip()])
    creationflags = 0
    if os.name == "nt":
        creationflags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
        close_fds=True,
    )
    return int(proc.pid)


def stop_cdp_timezone_guard(account_id: str) -> None:
    """停止指定账号的 CDP 时区守护线程。"""
    with _GUARDS_LOCK:
        guard = _GUARDS.pop(account_id, None)
    if guard is not None:
        guard.stop()


def get_cdp_guard_status(account_id: str) -> dict[str, Any]:
    """查询指定账号当前 CDP 时区守护状态。"""
    with _GUARDS_LOCK:
        guard = _GUARDS.get(account_id)
    if guard is None:
        return {
            "active": False,
            "connected": False,
            "cdp_port": None,
            "timezone": "",
            "locale": "",
            "applied_count": 0,
            "last_error": None,
        }
    return guard.status()


def _run_cli() -> int:
    parser = argparse.ArgumentParser(description="Detached CDP timezone/locale guard")
    parser.add_argument("--account", required=True)
    parser.add_argument("--cdp-port", type=int, required=True)
    parser.add_argument("--timezone", required=True)
    parser.add_argument("--locale", default="en-US")
    parser.add_argument("--deferred-url", default="")
    args = parser.parse_args()

    guard = CdpTimezoneGuard(
        account_id=args.account,
        cdp_port=args.cdp_port,
        timezone=args.timezone,
        locale=args.locale,
        deferred_url=args.deferred_url or None,
    )
    guard.start()
    try:
        while guard._thread.is_alive():
            guard._thread.join(timeout=1.0)
    except KeyboardInterrupt:
        guard.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run_cli())
