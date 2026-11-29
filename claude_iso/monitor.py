"""运行时 netstat 防漏巡检（公网直连 TCP / UDP / TUN Fake-IP）+ Mihomo 实时链路 + 终端仪表盘。"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cdp_guard import get_cdp_guard_status, stop_cdp_timezone_guard
from .config import AccountConfig, AppConfig, GlobalConfig
from .mihomo import fetch_mihomo_controller_snapshot, get_mihomo_status, stop_mihomo
from .sandboxie import detect_sandboxie, list_sandboxie_box_pids, terminate_sandboxie_box
from .utils import StateStore, now_iso, terminate_pid
from .verifier import verify_account_egress

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None

try:
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
except ImportError:  # pragma: no cover
    HAS_RICH = False

# 局域网广播/发现端口（默认单独标注，避免 mDNS/SSDP 误报刷屏）
BENIGN_LOCAL_UDP_PORTS = {5353, 1900, 5355}
# Clash / Mihomo TUN Fake-IP 常见网段（用于区分宿主机全局 TUN 接管与真正的公网直连）
TUN_FAKE_IP_NETWORKS = (ipaddress.ip_network("198.18.0.0/15"),)


@dataclass(frozen=True)
class NetConnection:
    proto: str
    local_ip: str | None
    local_port: int | None
    remote_ip: str | None
    remote_port: int | None
    state: str
    pid: int


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    ppid: int
    name: str
    cmdline: str


@dataclass(frozen=True)
class LeakFinding:
    account_id: str
    severity: str  # CRITICAL / WARN
    category: str  # PUBLIC_TCP_DIRECT / PUBLIC_UDP_DIRECT / NON_LOOPBACK_UDP / TUN_FAKE_IP_BYPASS / MIHOMO_UNEXPECTED_DIRECT
    pid: int
    process_name: str
    proto: str
    local_addr: str
    remote_addr: str
    state: str
    reason: str


@dataclass(frozen=True)
class KillSwitchEvent:
    timestamp: str
    account_id: str
    trigger: str  # CRITICAL_LEAK / IP_DRIFT
    action: str   # alert_only / stop_mihomo / kill_all
    detail: str
    killed_pids: tuple[int, ...] = ()
    mihomo_stopped: bool = False
    sandbox_terminated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "account_id": self.account_id,
            "trigger": self.trigger,
            "action": self.action,
            "detail": self.detail,
            "killed_pids": list(self.killed_pids),
            "mihomo_stopped": self.mihomo_stopped,
            "sandbox_terminated": self.sandbox_terminated,
        }


@dataclass
class AccountAudit:
    account_id: str
    display_name: str
    enabled: bool
    timezone: str
    language: str
    mihomo_port: int
    mihomo_running: bool
    mihomo_pid: int | None
    expected_ip: str
    last_check: dict[str, Any] | None
    app_proc_summary: dict[str, int] = field(default_factory=dict)
    docker_running: bool = False
    proxied_tcp_count: int = 0
    tun_fake_ip_count: int = 0
    mdns_udp_count: int = 0
    tcp_leaks: list[LeakFinding] = field(default_factory=list)
    udp_leaks: list[LeakFinding] = field(default_factory=list)
    tun_warnings: list[LeakFinding] = field(default_factory=list)
    mihomo_warnings: list[LeakFinding] = field(default_factory=list)
    mihomo_controller_ok: bool = False
    mihomo_selected_proxy: str | None = None
    mihomo_connections: list[dict[str, Any]] = field(default_factory=list)
    relay_pool_now: str | None = None
    sandbox_mode: str = "auto"
    sandbox_active: bool = False
    sandbox_verified: bool = False
    sandbox_box_pids: list[int] = field(default_factory=list)
    sandbox_escape_pids: list[int] = field(default_factory=list)
    sandbox_warnings: list[LeakFinding] = field(default_factory=list)
    cdp_guard: dict[str, Any] = field(default_factory=dict)
    kill_events: list[dict[str, Any]] = field(default_factory=list)
    last_kill_event: dict[str, Any] | None = None

    @property
    def all_findings(self) -> list[LeakFinding]:
        return [
            *self.tcp_leaks,
            *self.udp_leaks,
            *self.tun_warnings,
            *self.mihomo_warnings,
            *self.sandbox_warnings,
        ]

    @property
    def has_critical_leak(self) -> bool:
        return any(f.severity == "CRITICAL" for f in self.all_findings)


def parse_endpoint(raw: str) -> tuple[str | None, int | None]:
    """解析 Windows netstat 端点字符串（支持 IPv4、IPv6、[ip%zone]:port 与 *:*）。"""
    token = raw.strip()
    if not token or token == "*:*":
        return None, None

    if token.startswith("["):
        end_bracket = token.find("]")
        if end_bracket == -1:
            return None, None
        ip_part = token[1:end_bracket]
        if "%" in ip_part:
            ip_part = ip_part.split("%", 1)[0]
        rest = token[end_bracket + 1 :]
        port_val: int | None = None
        if rest.startswith(":"):
            port_str = rest[1:]
            if port_str.isdigit():
                port_val = int(port_str)
        return ip_part, port_val

    if ":" not in token:
        return token, None

    ip_part, port_str = token.rsplit(":", 1)
    if "%" in ip_part:
        ip_part = ip_part.split("%", 1)[0]
    port_val = int(port_str) if port_str.isdigit() else None
    return (None if ip_part == "*" else ip_part), port_val


def parse_netstat_output(output: str) -> list[NetConnection]:
    """解析 Windows `netstat -ano` 输出（兼容中英文系统表头）。"""
    results: list[NetConnection] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto == "TCP":
            if len(parts) >= 5 and parts[4].isdigit():
                local_raw, remote_raw, state, pid_str = parts[1], parts[2], parts[3].upper(), parts[4]
            elif len(parts) == 4 and parts[3].isdigit():
                local_raw, remote_raw, state, pid_str = parts[1], parts[2], "", parts[3]
            else:
                continue
        elif proto == "UDP":
            if len(parts) >= 4 and parts[3].isdigit():
                local_raw, remote_raw, state, pid_str = parts[1], parts[2], "", parts[3]
            else:
                continue
        else:
            continue

        local_ip, local_port = parse_endpoint(local_raw)
        remote_ip, remote_port = parse_endpoint(remote_raw)
        results.append(
            NetConnection(
                proto=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=state,
                pid=int(pid_str),
            )
        )
    return results


def is_loopback_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except ValueError:
        return False


def is_tun_fake_ip(ip_str: str | None) -> bool:
    """判断是否为 Clash / Mihomo TUN Fake-IP 地址（198.18.0.0/15）。"""
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in TUN_FAKE_IP_NETWORKS)


def is_public_ip(ip_str: str | None) -> bool:
    """判断是否为公网可路由 IP（排除回环、私网、TUN Fake-IP、链路本地与多播）。"""
    if not ip_str or is_tun_fake_ip(ip_str):
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False
    return True


_WIN32_TCP_STATE_MAP: dict[int, str] = {
    1: "CLOSED",
    2: "LISTENING",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT_1",
    7: "FIN_WAIT_2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}


def _collect_connections_win32() -> list[NetConnection] | None:
    """Windows 原生 iphlpapi.dll 采集 TCP/UDP (IPv4+IPv6) 套接字，零子进程 fork (~1-3ms)。"""
    if os.name != "nt":
        return None
    try:
        import ctypes
        import ctypes.wintypes as wt
        import struct

        AF_INET = 2  # noqa: N806
        AF_INET6 = 23  # noqa: N806
        TCP_TABLE_OWNER_PID_ALL = 5  # noqa: N806
        UDP_TABLE_OWNER_PID = 1  # noqa: N806
        NO_ERROR = 0  # noqa: N806
        ERROR_INSUFFICIENT_BUFFER = 122  # noqa: N806

        class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwState", wt.DWORD),
                ("dwLocalAddr", wt.DWORD),
                ("dwLocalPort", wt.DWORD),
                ("dwRemoteAddr", wt.DWORD),
                ("dwRemotePort", wt.DWORD),
                ("dwOwningPid", wt.DWORD),
            ]

        class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("ucLocalAddr", ctypes.c_ubyte * 16),
                ("dwLocalScopeId", wt.DWORD),
                ("dwLocalPort", wt.DWORD),
                ("ucRemoteAddr", ctypes.c_ubyte * 16),
                ("dwRemoteScopeId", wt.DWORD),
                ("dwRemotePort", wt.DWORD),
                ("dwState", wt.DWORD),
                ("dwOwningPid", wt.DWORD),
            ]

        class _MIB_UDPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwLocalAddr", wt.DWORD),
                ("dwLocalPort", wt.DWORD),
                ("dwOwningPid", wt.DWORD),
            ]

        class _MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("ucLocalAddr", ctypes.c_ubyte * 16),
                ("dwLocalScopeId", wt.DWORD),
                ("dwLocalPort", wt.DWORD),
                ("dwOwningPid", wt.DWORD),
            ]

        iphlpapi = ctypes.windll.iphlpapi
        get_tcp = iphlpapi.GetExtendedTcpTable
        get_tcp.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, wt.DWORD, wt.ULONG]
        get_tcp.restype = wt.DWORD

        get_udp = iphlpapi.GetExtendedUdpTable
        get_udp.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, wt.DWORD, wt.ULONG]
        get_udp.restype = wt.DWORD

        def _query_table(api_fn: Any, af: int, table_class: int) -> bytes | None:
            size = wt.DWORD(0)
            rc = api_fn(None, ctypes.byref(size), False, af, table_class, 0)
            if rc not in (NO_ERROR, ERROR_INSUFFICIENT_BUFFER) or size.value < 4:
                return b"" if rc == NO_ERROR else None
            for _ in range(4):
                buf = ctypes.create_string_buffer(size.value)
                rc = api_fn(buf, ctypes.byref(size), False, af, table_class, 0)
                if rc == NO_ERROR:
                    return buf.raw
                if rc != ERROR_INSUFFICIENT_BUFFER:
                    return None
            return None

        results: list[NetConnection] = []
        ntohs = socket.ntohs
        inet_ntop = socket.inet_ntop

        # 1) TCP IPv4
        raw = _query_table(get_tcp, AF_INET, TCP_TABLE_OWNER_PID_ALL)
        if raw is None:
            return None
        if len(raw) >= 4:
            count = struct.unpack_from("<I", raw, 0)[0]
            row_sz = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
            max_rows = min(count, (len(raw) - 4) // row_sz)
            for idx in range(max_rows):
                row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(raw, 4 + idx * row_sz)
                state = _WIN32_TCP_STATE_MAP.get(int(row.dwState), "")
                local_ip = socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr))
                local_port = ntohs(int(row.dwLocalPort) & 0xFFFF)
                if state == "LISTENING":
                    remote_ip = "0.0.0.0"
                    remote_port = 0
                else:
                    remote_ip = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
                    remote_port = ntohs(int(row.dwRemotePort) & 0xFFFF)
                results.append(
                    NetConnection(
                        proto="TCP",
                        local_ip=local_ip,
                        local_port=local_port,
                        remote_ip=remote_ip,
                        remote_port=remote_port,
                        state=state,
                        pid=int(row.dwOwningPid),
                    )
                )

        # 2) TCP IPv6
        raw = _query_table(get_tcp, AF_INET6, TCP_TABLE_OWNER_PID_ALL)
        if raw is not None and len(raw) >= 4:
            count = struct.unpack_from("<I", raw, 0)[0]
            row_sz = ctypes.sizeof(_MIB_TCP6ROW_OWNER_PID)
            max_rows = min(count, (len(raw) - 4) // row_sz)
            for idx in range(max_rows):
                row = _MIB_TCP6ROW_OWNER_PID.from_buffer_copy(raw, 4 + idx * row_sz)
                state = _WIN32_TCP_STATE_MAP.get(int(row.dwState), "")
                local_ip = inet_ntop(socket.AF_INET6, bytes(row.ucLocalAddr))
                local_port = ntohs(int(row.dwLocalPort) & 0xFFFF)
                if state == "LISTENING":
                    remote_ip = "::"
                    remote_port = 0
                else:
                    remote_ip = inet_ntop(socket.AF_INET6, bytes(row.ucRemoteAddr))
                    remote_port = ntohs(int(row.dwRemotePort) & 0xFFFF)
                results.append(
                    NetConnection(
                        proto="TCP",
                        local_ip=local_ip,
                        local_port=local_port,
                        remote_ip=remote_ip,
                        remote_port=remote_port,
                        state=state,
                        pid=int(row.dwOwningPid),
                    )
                )

        # 3) UDP IPv4
        raw = _query_table(get_udp, AF_INET, UDP_TABLE_OWNER_PID)
        if raw is None:
            return None
        if len(raw) >= 4:
            count = struct.unpack_from("<I", raw, 0)[0]
            row_sz = ctypes.sizeof(_MIB_UDPROW_OWNER_PID)
            max_rows = min(count, (len(raw) - 4) // row_sz)
            for idx in range(max_rows):
                row = _MIB_UDPROW_OWNER_PID.from_buffer_copy(raw, 4 + idx * row_sz)
                results.append(
                    NetConnection(
                        proto="UDP",
                        local_ip=socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr)),
                        local_port=ntohs(int(row.dwLocalPort) & 0xFFFF),
                        remote_ip=None,
                        remote_port=None,
                        state="",
                        pid=int(row.dwOwningPid),
                    )
                )

        # 4) UDP IPv6
        raw = _query_table(get_udp, AF_INET6, UDP_TABLE_OWNER_PID)
        if raw is not None and len(raw) >= 4:
            count = struct.unpack_from("<I", raw, 0)[0]
            row_sz = ctypes.sizeof(_MIB_UDP6ROW_OWNER_PID)
            max_rows = min(count, (len(raw) - 4) // row_sz)
            for idx in range(max_rows):
                row = _MIB_UDP6ROW_OWNER_PID.from_buffer_copy(raw, 4 + idx * row_sz)
                results.append(
                    NetConnection(
                        proto="UDP",
                        local_ip=inet_ntop(socket.AF_INET6, bytes(row.ucLocalAddr)),
                        local_port=ntohs(int(row.dwLocalPort) & 0xFFFF),
                        remote_ip=None,
                        remote_port=None,
                        state="",
                        pid=int(row.dwOwningPid),
                    )
                )

        return results
    except Exception:
        return None


def collect_netstat_connections() -> list[NetConnection]:
    """采集当前系统 TCP/UDP 套接字（Windows 优先原生 iphlpapi.dll 零 fork，失败时自动降级 netstat -ano）。"""
    fast = _collect_connections_win32()
    if fast is not None:
        return fast

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    res = subprocess.run(
        ["netstat", "-ano"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=10,
        creationflags=creationflags,
    )
    return parse_netstat_output(res.stdout)


_CMDLINE_TARGET_HINTS = (
    "mihomo",
    "chrome",
    "msedge",
    "claude",
    "node",
    "python",
    "pwsh",
    "powershell",
    "cmd",
    "start",
    "sandbox",
    "docker",
    "wsl",
    "electron",
)


def _snapshot_processes_win32_fast() -> dict[int, ProcInfo] | None:
    """Windows 原生 Toolhelp32 极速枚举全部进程 (~25ms)，仅对受管目标进程按需取 cmdline。"""
    if os.name != "nt":
        return None
    try:
        import ctypes
        import ctypes.wintypes as wt

        TH32CS_SNAPPROCESS = 0x00000002  # noqa: N806

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wt.DWORD),
                ("cntUsage", wt.DWORD),
                ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", wt.LONG),
                ("dwFlags", wt.DWORD),
                ("szExeFile", wt.WCHAR * 260),
            ]

        k32 = ctypes.windll.kernel32
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap in (0, -1, ctypes.c_void_p(-1).value):
            return None
        procs: dict[int, ProcInfo] = {}
        try:
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    pid = int(pe.th32ProcessID)
                    ppid = int(pe.th32ParentProcessID)
                    name = str(pe.szExeFile or "")
                    cmdline = ""
                    if psutil is not None:
                        low = name.lower()
                        if any(tok in low for tok in _CMDLINE_TARGET_HINTS):
                            try:
                                cmd_list = psutil.Process(pid).cmdline()
                                if isinstance(cmd_list, list):
                                    cmdline = " ".join(str(x) for x in cmd_list)
                                elif cmd_list:
                                    cmdline = str(cmd_list)
                            except Exception:
                                pass
                    procs[pid] = ProcInfo(pid=pid, ppid=ppid, name=name, cmdline=cmdline)
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            k32.CloseHandle(snap)
        return procs
    except Exception:
        return None


def snapshot_processes() -> dict[int, ProcInfo]:
    """获取当前系统进程快照（Windows 优先 Win32 Toolhelp32 + 按需 cmdline，避免 psutil 首次 9s 阻塞）。"""
    fast = _snapshot_processes_win32_fast()
    if fast is not None:
        return fast

    procs: dict[int, ProcInfo] = {}
    if psutil is not None:
        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
            try:
                info = proc.info
                pid = int(info["pid"])
                ppid = int(info.get("ppid") or 0)
                name = str(info.get("name") or "")
                cmd_list = info.get("cmdline") or []
                cmdline = " ".join(str(x) for x in cmd_list) if isinstance(cmd_list, list) else str(cmd_list)
                procs[pid] = ProcInfo(pid=pid, ppid=ppid, name=name, cmdline=cmdline)
            except Exception:
                continue
        return procs

    if os.name == "nt":
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId,ParentProcessId,Name,CommandLine | "
            "ConvertTo-Json -Compress"
        )
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=10,
            creationflags=creationflags,
        )
        if res.returncode == 0 and res.stdout.strip():
            try:
                parsed = json.loads(res.stdout)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    if not isinstance(item, dict) or item.get("ProcessId") is None:
                        continue
                    pid = int(item["ProcessId"])
                    procs[pid] = ProcInfo(
                        pid=pid,
                        ppid=int(item.get("ParentProcessId") or 0),
                        name=str(item.get("Name") or ""),
                        cmdline=str(item.get("CommandLine") or ""),
                    )
            except json.JSONDecodeError:
                pass
    return procs


def _expand_descendants(root_pids: set[int], procs: dict[int, ProcInfo]) -> set[int]:
    children_map: dict[int, list[int]] = {}
    for proc in procs.values():
        children_map.setdefault(proc.ppid, []).append(proc.pid)

    result = set(root_pids)
    stack = list(root_pids)
    while stack:
        current = stack.pop()
        for child in children_map.get(current, ()):
            if child not in result:
                result.add(child)
                stack.append(child)
    return result


def _path_marker_in_cmdline(marker: str, norm_cmd: str) -> bool:
    """按完整目录边界匹配命令行路径，彻底杜绝 acc1 误匹配 acc10 等前缀碰撞。"""
    if not marker or not norm_cmd:
        return False
    pattern = re.escape(marker) + r"""(?:[\\/'"\s]|$)"""
    return re.search(pattern, norm_cmd) is not None


def discover_account_pids(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state: dict[str, Any],
    procs: dict[int, ProcInfo],
) -> tuple[set[int], set[int]]:
    """归属该账号的 (mihomo_pids, app_pids)，按完整目录边界匹配并覆盖沙盒真实目标进程树。"""
    mihomo_roots: set[int] = set()
    app_roots: set[int] = set()

    mihomo_info = state.get("mihomo")
    if mihomo_info and mihomo_info.get("pid"):
        mihomo_roots.add(int(mihomo_info["pid"]))

    for app in state.get("apps", []):
        if app.get("pid"):
            app_roots.add(int(app["pid"]))
        for spid in app.get("sandbox_pids") or []:
            if spid:
                app_roots.add(int(spid))

    profile_marker = os.path.normcase(str((global_cfg.runtime_dir / "profiles" / account.account_id).resolve()))
    mihomo_marker = os.path.normcase(str((global_cfg.runtime_dir / "mihomo" / account.account_id).resolve()))

    for pid, proc in procs.items():
        norm_cmd = os.path.normcase(proc.cmdline)
        if _path_marker_in_cmdline(mihomo_marker, norm_cmd) and "mihomo" in proc.name.lower():
            mihomo_roots.add(pid)
        elif _path_marker_in_cmdline(profile_marker, norm_cmd):
            app_roots.add(pid)

    mihomo_pids = _expand_descendants(mihomo_roots, procs)
    app_pids = _expand_descendants(app_roots, procs) - mihomo_pids
    return mihomo_pids, app_pids


_RELAY_DNS_CACHE: dict[str, tuple[float, set[str]]] = {}
_RELAY_DNS_TTL_SEC = 120.0


def _resolve_relay_ips(relay_server: str) -> set[str]:
    ips: set[str] = set()
    host = relay_server.strip()
    if not host or "${" in host or "CHANGE_ME_" in host:
        return ips
    try:
        ips.add(str(ipaddress.ip_address(host)))
        return ips
    except ValueError:
        pass
    low = host.lower()
    if low.endswith((".example", ".example.com", ".invalid", ".localhost")):
        return ips
    now = time.monotonic()
    cached = _RELAY_DNS_CACHE.get(low)
    if cached is not None and (now - cached[0]) < _RELAY_DNS_TTL_SEC:
        return set(cached[1])
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            if family in (socket.AF_INET, socket.AF_INET6):
                ips.add(sockaddr[0])
    except OSError:
        pass
    _RELAY_DNS_CACHE[low] = (now, set(ips))
    return ips


def _list_running_docker_containers() -> set[str]:
    if not shutil.which("docker"):
        return set()
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        res = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
            creationflags=creationflags,
        )
        if res.returncode != 0:
            return set()
        return {line.strip() for line in res.stdout.splitlines() if line.strip()}
    except Exception:
        return set()


def _fmt_addr(ip: str | None, port: int | None) -> str:
    ip_txt = ip or "*"
    port_txt = "*" if port is None else str(port)
    if ":" in ip_txt and not ip_txt.startswith("["):
        return f"[{ip_txt}]:{port_txt}"
    return f"{ip_txt}:{port_txt}"


def audit_account_connections(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state: dict[str, Any],
    mihomo_status: dict[str, Any],
    connections: list[NetConnection],
    procs: dict[int, ProcInfo],
    running_containers: set[str] | None = None,
    relay_ips_override: set[str] | None = None,
    controller_snapshot: dict[str, Any] | None = None,
    sandbox_box_pids: set[int] | None = None,
) -> AccountAudit:
    """对单个账号执行进程归属、netstat 防漏（含 TUN Fake-IP 识别）与 Mihomo 链路审计。"""
    mihomo_pids, app_pids = discover_account_pids(account, global_cfg, state, procs)

    app_summary: dict[str, int] = {}
    for pid in app_pids:
        proc = procs.get(pid)
        if proc:
            label = Path(proc.name).stem.lower() or "proc"
            app_summary[label] = app_summary.get(label, 0) + 1

    expected_container = f"claude-iso-{account.account_id}"
    docker_running = bool(running_containers and expected_container in running_containers)

    ctrl = controller_snapshot or {}
    apps_in_state = state.get("apps") or []
    sb_active = any(bool(item.get("sandbox_active")) for item in apps_in_state if isinstance(item, dict))
    audit = AccountAudit(
        account_id=account.account_id,
        display_name=account.display_name,
        enabled=account.enabled,
        timezone=account.timezone,
        language=account.language,
        mihomo_port=account.mihomo_port,
        mihomo_running=bool(mihomo_status.get("running")),
        mihomo_pid=mihomo_status.get("pid"),
        expected_ip=account.expected_exit_ip_display,
        last_check=state.get("last_check"),
        app_proc_summary=app_summary,
        docker_running=docker_running,
        mihomo_controller_ok=bool(ctrl.get("controller_ok")),
        mihomo_selected_proxy=ctrl.get("selected_proxy"),
        mihomo_connections=list(ctrl.get("connections") or []),
        relay_pool_now=ctrl.get("relay_pool_now"),
        sandbox_mode=account.sandbox_mode,
        sandbox_active=sb_active,
        cdp_guard=get_cdp_guard_status(account.account_id),
        kill_events=list(state.get("kill_events") or []),
    )

    if sandbox_box_pids is not None:
        audit.sandbox_box_pids = sorted(sandbox_box_pids)
        if sb_active and app_pids:
            # 仅对要求运行在沙盒内的应用做越狱/逃逸检测；显式 sandbox_active=False 的应用（如原生/Docker/WSL Claude Code）
            # 及其子进程树不纳入 SANDBOX_ESCAPE（它们仍接受下方的 TCP/UDP 直连防漏审计）
            non_sandbox_roots: set[int] = set()
            for item in apps_in_state:
                if isinstance(item, dict) and not bool(item.get("sandbox_active")) and item.get("pid"):
                    non_sandbox_roots.add(int(item["pid"]))
            non_sandbox_pids = _expand_descendants(non_sandbox_roots, procs) if non_sandbox_roots else set()
            # 宿主机终端/启动器外壳进程不在沙盒内（如 Start.exe 或 GUI 拉起沙盒 CLI 的 cmd.exe / conhost.exe）
            host_wrapper_names = {"start.exe", "cmd.exe", "conhost.exe", "openconsole.exe"}

            escaped: list[int] = []
            for pid in sorted(app_pids - non_sandbox_pids):
                proc_obj = procs.get(pid)
                pname = proc_obj.name.lower() if proc_obj else ""
                if pname in host_wrapper_names:
                    continue
                if pid not in sandbox_box_pids:
                    escaped.append(pid)
                    audit.sandbox_warnings.append(
                        LeakFinding(
                            account_id=account.account_id,
                            severity="CRITICAL",
                            category="SANDBOX_ESCAPE",
                            pid=pid,
                            process_name=proc_obj.name if proc_obj else f"pid:{pid}",
                            proto="PROC",
                            local_addr="-",
                            remote_addr=account.sandbox_name or f"ClaudeIso_{account.account_id}",
                            state="OUTSIDE_SANDBOX",
                            reason="受管隔离应用未运行在指定 Sandboxie 沙盒内（存在逃逸或裸奔风险）",
                        )
                    )
            audit.sandbox_escape_pids = escaped
            if not escaped and sandbox_box_pids:
                audit.sandbox_verified = True
        elif sb_active and sandbox_box_pids:
            audit.sandbox_verified = True

    if relay_ips_override is not None:
        relay_ips = relay_ips_override
    elif not mihomo_pids:
        relay_ips = set()
    elif account.use_relay:
        relay_ips = set(_resolve_relay_ips(str(account.relay.get("server", ""))))
        for fb in account.relay_fallbacks:
            relay_ips |= _resolve_relay_ips(str(fb.get("server", "")))
    else:
        relay_ips = set(_resolve_relay_ips(str(account.exit_proxy.get("server", ""))))
    allowed_mihomo_bootstrap = set(global_cfg.bootstrap_dns) | {"1.1.1.1", "1.0.0.1"}

    for conn in connections:
        proc_name = procs[conn.pid].name if conn.pid in procs else f"pid:{conn.pid}"
        local_str = _fmt_addr(conn.local_ip, conn.local_port)
        remote_str = _fmt_addr(conn.remote_ip, conn.remote_port)

        if conn.pid in app_pids:
            if conn.proto == "TCP":
                if conn.state == "LISTENING":
                    continue
                if is_loopback_ip(conn.remote_ip) and conn.remote_port == account.mihomo_port:
                    audit.proxied_tcp_count += 1
                elif is_tun_fake_ip(conn.remote_ip):
                    audit.tun_fake_ip_count += 1
                    audit.tun_warnings.append(
                        LeakFinding(
                            account_id=account.account_id,
                            severity="WARN",
                            category="TUN_FAKE_IP_BYPASS",
                            pid=conn.pid,
                            process_name=proc_name,
                            proto="TCP",
                            local_addr=local_str,
                            remote_addr=remote_str,
                            state=conn.state or "-",
                            reason="命中宿主机 TUN Fake-IP (198.18.x.x)，流量落入全局 TUN 而非本账号独立代理端口",
                        )
                    )
                elif is_public_ip(conn.remote_ip):
                    audit.tcp_leaks.append(
                        LeakFinding(
                            account_id=account.account_id,
                            severity="CRITICAL",
                            category="PUBLIC_TCP_DIRECT",
                            pid=conn.pid,
                            process_name=proc_name,
                            proto="TCP",
                            local_addr=local_str,
                            remote_addr=remote_str,
                            state=conn.state or "-",
                            reason="隔离应用出现公网直连 TCP（未走本机 Mihomo 代理端口）",
                        )
                    )
            elif conn.proto == "UDP":
                if is_tun_fake_ip(conn.remote_ip):
                    audit.tun_fake_ip_count += 1
                    audit.tun_warnings.append(
                        LeakFinding(
                            account_id=account.account_id,
                            severity="WARN",
                            category="TUN_FAKE_IP_BYPASS",
                            pid=conn.pid,
                            process_name=proc_name,
                            proto="UDP",
                            local_addr=local_str,
                            remote_addr=remote_str,
                            state="-",
                            reason="UDP 流量命中宿主机 TUN Fake-IP (198.18.x.x)，可能绕过账号独立端口",
                        )
                    )
                elif is_public_ip(conn.remote_ip):
                    audit.udp_leaks.append(
                        LeakFinding(
                            account_id=account.account_id,
                            severity="CRITICAL",
                            category="PUBLIC_UDP_DIRECT",
                            pid=conn.pid,
                            process_name=proc_name,
                            proto="UDP",
                            local_addr=local_str,
                            remote_addr=remote_str,
                            state="-",
                            reason="隔离应用出现公网直连 UDP 泄露",
                        )
                    )
                elif not is_loopback_ip(conn.local_ip):
                    if conn.local_port in BENIGN_LOCAL_UDP_PORTS:
                        audit.mdns_udp_count += 1
                    else:
                        audit.udp_leaks.append(
                            LeakFinding(
                                account_id=account.account_id,
                                severity="WARN",
                                category="NON_LOOPBACK_UDP",
                                pid=conn.pid,
                                process_name=proc_name,
                                proto="UDP",
                                local_addr=local_str,
                                remote_addr=remote_str,
                                state="-",
                                reason="隔离应用监听/占用非回环 UDP 套接字（可能存在 WebRTC/QUIC 泄露风险）",
                            )
                        )

        elif conn.pid in mihomo_pids:
            if conn.state == "LISTENING":
                continue
            if is_public_ip(conn.remote_ip):
                if conn.remote_ip in relay_ips or conn.remote_ip in allowed_mihomo_bootstrap:
                    continue
                audit.mihomo_warnings.append(
                    LeakFinding(
                        account_id=account.account_id,
                        severity="WARN",
                        category="MIHOMO_UNEXPECTED_DIRECT",
                        pid=conn.pid,
                        process_name=proc_name,
                        proto=conn.proto,
                        local_addr=local_str,
                        remote_addr=remote_str,
                        state=conn.state or "-",
                        reason="Mihomo 出现非中转节点/非引导 DNS 的公网连接，请核对路由配置",
                    )
                )

    return audit


def enforce_kill_switch(
    account: AccountConfig,
    audit: AccountAudit,
    global_cfg: GlobalConfig,
    state_store: StateStore,
    dry_run: bool = False,
) -> KillSwitchEvent | None:
    """当检测到严重直连泄露或出口 IP 漂移时，按策略自动切断出口或终止受管进程。"""
    if not account.kill_switch_enabled:
        return None

    trigger: str | None = None
    detail = ""

    if audit.sandbox_escape_pids:
        trigger = "SANDBOX_ESCAPE"
        detail = f"检测到 {len(audit.sandbox_escape_pids)} 个受管进程脱离沙盒裸奔 (PID: {', '.join(str(p) for p in audit.sandbox_escape_pids)})"
    elif audit.has_critical_leak:
        trigger = "CRITICAL_LEAK"
        crit_items = [f for f in audit.all_findings if f.severity == "CRITICAL"]
        first = crit_items[0]
        detail = f"发现 {len(crit_items)} 条严重直连泄露（例如 {first.process_name} -> {first.remote_addr}）"
    elif account.strict_ip_lock and isinstance(audit.last_check, dict):
        chk = audit.last_check
        is_active = bool(audit.mihomo_running or audit.app_proc_summary or audit.docker_running)
        if chk.get("ok") is False and chk.get("actual_ip") and is_active:
            trigger = "IP_DRIFT"
            detail = f"出口 IP 漂移至 {chk.get('actual_ip')}（期望 {audit.expected_ip}）"

    if trigger is None:
        return None

    action = (global_cfg.kill_switch_action or "stop_mihomo").strip().lower()
    effective_action = action
    killed_pids: list[int] = []
    mihomo_stopped = False
    sandbox_terminated = False

    if not dry_run:
        if action == "stop_mihomo":
            # 脱笼或绕过代理的公网直连进程无法靠“仅停 Mihomo”阻断，必须同步精准查杀涉事 PID
            if trigger in ("SANDBOX_ESCAPE", "CRITICAL_LEAK"):
                offending_pids = {
                    f.pid
                    for f in audit.all_findings
                    if f.severity == "CRITICAL" and f.category != "MIHOMO_UNEXPECTED_DIRECT" and f.pid > 0
                } | set(audit.sandbox_escape_pids)
                for pid in sorted(offending_pids):
                    if terminate_pid(pid, include_tree=True):
                        killed_pids.append(pid)
                if killed_pids:
                    effective_action = "kill_leaking_pids+stop_mihomo"
            mihomo_stopped = stop_mihomo(account.account_id, state_store, purge_config=False)
        elif action == "kill_all":
            stop_cdp_timezone_guard(account.account_id)
            procs = snapshot_processes()
            st = state_store.load(account.account_id)
            _, app_pids = discover_account_pids(account, global_cfg, st, procs)
            leak_pids = {
                f.pid
                for f in audit.all_findings
                if f.severity == "CRITICAL" and f.category != "MIHOMO_UNEXPECTED_DIRECT"
            } | set(audit.sandbox_escape_pids)
            for pid in sorted(app_pids | leak_pids):
                if terminate_pid(pid, include_tree=True):
                    killed_pids.append(pid)

            sb = detect_sandboxie(global_cfg)
            if sb["installed"] and sb["start_exe"]:
                sandbox_terminated = terminate_sandboxie_box(
                    account.sandbox_name or f"ClaudeIso_{account.account_id}",
                    sb["start_exe"],
                )

            st["apps"] = []
            state_store.save(account.account_id, st)
            mihomo_stopped = stop_mihomo(account.account_id, state_store, purge_config=False)

    event = KillSwitchEvent(
        timestamp=now_iso(),
        account_id=account.account_id,
        trigger=trigger,
        action=effective_action,
        detail=detail,
        killed_pids=tuple(killed_pids),
        mihomo_stopped=mihomo_stopped,
        sandbox_terminated=sandbox_terminated,
    )
    if not dry_run:
        ev_dict = event.to_dict()
        state_store.append_kill_event(account.account_id, ev_dict)
        state_store.increment_guard_stats(
            account.account_id,
            direct_leaks=1 if trigger in ("CRITICAL_LEAK", "SANDBOX_ESCAPE") else 0,
            kill_blocks=1,
        )
        audit.kill_events.insert(0, ev_dict)
        audit.last_kill_event = ev_dict
    return event


def collect_all_audits(
    app_cfg: AppConfig,
    state_store: StateStore,
    verify_running_ip: bool = False,
    enforce_kill: bool = False,
    verify_include_purity: bool = False,
    verify_include_services: bool = False,
) -> list[AccountAudit]:
    """一次采集全系统连接快照、进程树、Docker 与运行中 Mihomo Controller 链路状态。"""
    # 先快速检查是否有任意账号处于运行中或已登记应用，全部待命时跳过昂贵的套接字/docker 扫描
    pre_states: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    any_active = False
    need_docker_check = False
    for acc_id, account in app_cfg.accounts.items():
        m_st = get_mihomo_status(account, state_store)
        st = state_store.load(acc_id)
        apps = st.get("apps") or []
        if m_st["running"] or apps:
            any_active = True
        if any(isinstance(a, dict) and a.get("container_name") for a in apps):
            need_docker_check = True
        pre_states[acc_id] = (m_st, st)

    connections = collect_netstat_connections() if any_active else []
    procs = snapshot_processes() if any_active else {}
    containers = _list_running_docker_containers() if need_docker_check else set()
    sb_info = detect_sandboxie(app_cfg.global_cfg) if any_active else {"installed": False, "start_exe": ""}
    audits: list[AccountAudit] = []

    for acc_id, account in app_cfg.accounts.items():
        mihomo_st, state = pre_states[acc_id]
        if verify_running_ip and mihomo_st["running"]:
            # 默认仅执行轻量 IP 漂移探测，保留同 IP 已有纯净度结果，避免周期巡检耗尽免费第三方 API 配额
            verify_account_egress(
                account,
                app_cfg.global_cfg,
                state_store=state_store,
                include_purity=verify_include_purity,
                include_services=verify_include_services,
            )
            state = state_store.load(acc_id)

        ctrl_snap: dict[str, Any] | None = None
        if mihomo_st["running"]:
            m_info = state.get("mihomo") or {}
            ctrl_snap = fetch_mihomo_controller_snapshot(
                controller_port=account.controller_port,
                controller_secret=m_info.get("controller_secret"),
                group_name=f"CHAIN-{account.account_id}",
            )

        box_pids: set[int] | None = None
        if (
            any_active
            and sb_info.get("installed")
            and sb_info.get("start_exe")
            and account.sandbox_mode != "process"
            and bool(state.get("apps"))
        ):
            box_name = account.sandbox_name or f"ClaudeIso_{account.account_id}"
            raw_box_pids = list_sandboxie_box_pids(box_name, sb_info["start_exe"])
            if raw_box_pids is not None:
                box_pids = set(raw_box_pids)

        audit = audit_account_connections(
            account=account,
            global_cfg=app_cfg.global_cfg,
            state=state,
            mihomo_status=mihomo_st,
            connections=connections,
            procs=procs,
            running_containers=containers,
            controller_snapshot=ctrl_snap,
            sandbox_box_pids=box_pids,
        )
        if enforce_kill:
            enforce_kill_switch(account, audit, app_cfg.global_cfg, state_store)
        audits.append(audit)
    return audits


def _format_check_status(audit: AccountAudit) -> tuple[str, str]:
    chk = audit.last_check
    if not chk:
        return "UNCHECKED", "dim"
    actual = chk.get("actual_ip") or "-"
    loc = chk.get("loc") or ""
    colo = chk.get("colo") or ""
    purity = chk.get("purity") or {}
    score = purity.get("trust_score")
    suffix = f" ({loc}/{colo})" if loc or colo else ""
    score_txt = f" [{score}分]" if score is not None else ""
    if chk.get("ok"):
        return f"OK {actual}{suffix}{score_txt}", "green"
    return f"BLOCK {actual}{suffix}", "bold red"


def _format_apps(audit: AccountAudit) -> str:
    parts = [f"{name}×{cnt}" for name, cnt in sorted(audit.app_proc_summary.items())]
    if audit.docker_running:
        parts.append(f"docker(claude-iso-{audit.account_id})")
    return ", ".join(parts) if parts else "-"


def _format_leak_cell(audit: AccountAudit) -> tuple[str, str]:
    crit_tcp = len(audit.tcp_leaks)
    crit_udp = sum(1 for f in audit.udp_leaks if f.severity == "CRITICAL")
    warn_udp = sum(1 for f in audit.udp_leaks if f.severity != "CRITICAL")
    warn_tun = len(audit.tun_warnings)
    warn_mihomo = len(audit.mihomo_warnings)

    if crit_tcp or crit_udp:
        tags = []
        if crit_tcp:
            tags.append(f"TCP泄露×{crit_tcp}")
        if crit_udp:
            tags.append(f"UDP泄露×{crit_udp}")
        return " ".join(tags), "bold red"
    if warn_tun or warn_udp or warn_mihomo:
        tags = []
        if warn_tun:
            tags.append(f"TUN落入×{warn_tun}")
        if warn_udp:
            tags.append(f"UDP告警×{warn_udp}")
        if warn_mihomo:
            tags.append(f"Mihomo告警×{warn_mihomo}")
        return " ".join(tags), "yellow"
    if audit.proxied_tcp_count > 0:
        return f"CLEAN (代理TCP:{audit.proxied_tcp_count})", "green"
    return "CLEAN", "green"


def build_rich_dashboard(audits: list[AccountAudit], interval: int | None = None) -> Any:
    """构建 rich 终端状态面板与泄露明细。"""
    title_suffix = f" | 每 {interval}s 刷新 (Ctrl+C 退出)" if interval else ""
    table = Table(
        title=f"Claude 多账号隔离与防漏监控面板 [{now_iso()}]{title_suffix}",
        expand=True,
        show_lines=False,
    )
    table.add_column("账号", style="bold cyan", no_wrap=True)
    table.add_column("Mihomo / 端口", no_wrap=True)
    table.add_column("锁死出口 IP", no_wrap=True)
    table.add_column("最近 Trace / 纯净度", no_wrap=True)
    table.add_column("时区 / 语言", no_wrap=True)
    table.add_column("运行中隔离环境")
    table.add_column("Netstat 巡检", no_wrap=True)

    all_findings: list[LeakFinding] = []
    for item in audits:
        acc_label = item.account_id if item.enabled else f"{item.account_id} (off)"
        mihomo_txt = (
            Text(f"UP :{item.mihomo_port} (PID {item.mihomo_pid})", style="green")
            if item.mihomo_running
            else Text(f"DOWN :{item.mihomo_port}", style="dim")
        )
        chk_txt, chk_style = _format_check_status(item)
        leak_txt, leak_style = _format_leak_cell(item)
        table.add_row(
            acc_label,
            mihomo_txt,
            item.expected_ip,
            Text(chk_txt, style=chk_style),
            f"{item.timezone} / {item.language}",
            _format_apps(item),
            Text(leak_txt, style=leak_style),
        )
        all_findings.extend(item.all_findings)

    if not all_findings:
        footer = Panel(
            Text("当前未发现受管进程的公网直连 TCP、公网 UDP 泄露或全局 TUN 串流。", style="green"),
            title="Netstat 实时防漏审计",
            border_style="green",
        )
        return Group(table, footer)

    leak_table = Table(expand=True, show_lines=False)
    leak_table.add_column("级别", no_wrap=True)
    leak_table.add_column("账号", no_wrap=True)
    leak_table.add_column("进程 (PID)", no_wrap=True)
    leak_table.add_column("协议", no_wrap=True)
    leak_table.add_column("本地 -> 远端")
    leak_table.add_column("说明")

    for finding in all_findings[:20]:
        sev_style = "bold red" if finding.severity == "CRITICAL" else "yellow"
        leak_table.add_row(
            Text(finding.severity, style=sev_style),
            finding.account_id,
            f"{finding.process_name} ({finding.pid})",
            finding.proto,
            f"{finding.local_addr} -> {finding.remote_addr} [{finding.state}]",
            finding.reason,
        )

    border = "red" if any(f.severity == "CRITICAL" for f in all_findings) else "yellow"
    return Group(table, Panel(leak_table, title="Netstat 异常连接告警明细", border_style=border))


def render_plain_dashboard(audits: list[AccountAudit]) -> str:
    """无 rich 依赖时的纯文本对齐仪表盘。"""
    lines = [
        f"=== Claude 多账号隔离状态与防漏巡检 [{now_iso()}] ===",
        f"{'账号':<10} {'Mihomo':<18} {'锁死IP':<16} {'Trace校验':<28} {'时区/语言':<28} {'Netstat':<18} {'运行环境'}",
        "-" * 136,
    ]
    all_findings: list[LeakFinding] = []
    for item in audits:
        mihomo = f"UP:{item.mihomo_port}" if item.mihomo_running else f"DOWN:{item.mihomo_port}"
        chk_txt, _ = _format_check_status(item)
        leak_txt, _ = _format_leak_cell(item)
        tz_lang = f"{item.timezone}/{item.language}"
        lines.append(
            f"{item.account_id:<10} {mihomo:<18} {item.expected_ip:<16} "
            f"{chk_txt:<28} {tz_lang:<28} {leak_txt:<18} {_format_apps(item)}"
        )
        all_findings.extend(item.all_findings)

    if all_findings:
        lines.append("")
        lines.append("[告警明细]")
        for f in all_findings[:20]:
            lines.append(
                f"  [{f.severity}] {f.account_id} {f.process_name}(PID {f.pid}) "
                f"{f.proto} {f.local_addr} -> {f.remote_addr} [{f.state}] : {f.reason}"
            )
    else:
        lines.append("")
        lines.append("[CLEAN] 未发现受管进程公网直连 TCP、公网 UDP 或全局 TUN 串流。")
    return "\n".join(lines)


def print_status_once(
    app_cfg: AppConfig,
    state_store: StateStore,
    verify_ip: bool = False,
    kill_switch: bool = False,
) -> int:
    """输出单次状态与防漏巡检；存在严重泄露返回退出码 2。"""
    audits = collect_all_audits(
        app_cfg,
        state_store,
        verify_running_ip=verify_ip,
        enforce_kill=kill_switch,
    )
    if HAS_RICH:
        Console().print(build_rich_dashboard(audits))
    else:
        print(render_plain_dashboard(audits))
    return 2 if any(a.has_critical_leak for a in audits) else 0


def run_monitor_dashboard(
    app_cfg: AppConfig,
    state_store: StateStore,
    interval: int = 3,
    verify_ip_every: int = 0,
    once: bool = False,
    kill_switch: bool = False,
) -> int:
    """运行持续刷新终端仪表盘（或 --once 单次巡检）。"""
    if once:
        return print_status_once(
            app_cfg,
            state_store,
            verify_ip=(verify_ip_every > 0),
            kill_switch=kill_switch,
        )

    last_verify = 0.0
    if HAS_RICH:
        console = Console()
        try:
            with Live(console=console, refresh_per_second=2, screen=False) as live:
                while True:
                    now_ts = time.monotonic()
                    do_verify = verify_ip_every > 0 and (now_ts - last_verify >= verify_ip_every)
                    if do_verify:
                        last_verify = now_ts
                    audits = collect_all_audits(
                        app_cfg,
                        state_store,
                        verify_running_ip=do_verify,
                        enforce_kill=kill_switch,
                    )
                    live.update(build_rich_dashboard(audits, interval=interval))
                    time.sleep(max(1, interval))
        except KeyboardInterrupt:
            return 0
    else:
        try:
            while True:
                now_ts = time.monotonic()
                do_verify = verify_ip_every > 0 and (now_ts - last_verify >= verify_ip_every)
                if do_verify:
                    last_verify = now_ts
                audits = collect_all_audits(
                    app_cfg,
                    state_store,
                    verify_running_ip=do_verify,
                    enforce_kill=kill_switch,
                )
                os.system("cls" if os.name == "nt" else "clear")
                print(render_plain_dashboard(audits))
                print(f"\n每 {interval} 秒自动刷新，按 Ctrl+C 退出...")
                time.sleep(max(1, interval))
        except KeyboardInterrupt:
            return 0
