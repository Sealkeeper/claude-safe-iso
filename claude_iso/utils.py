"""通用工具：状态存储、Windows 进程管理、端口检测、二进制路径解析与时区比对。"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import socket
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover - 无 psutil 时自动降级
    psutil = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# 常见 Windows TimeZoneKeyName 到 IANA 时区的映射，用于启动前时区一致性提示
WINDOWS_TZ_TO_IANA: dict[str, str] = {
    "China Standard Time": "Asia/Shanghai",
    "Taipei Standard Time": "Asia/Taipei",
    "Singapore Standard Time": "Asia/Singapore",
    "Tokyo Standard Time": "Asia/Tokyo",
    "Korea Standard Time": "Asia/Seoul",
    "Pacific Standard Time": "America/Los_Angeles",
    "Mountain Standard Time": "America/Denver",
    "Central Standard Time": "America/Chicago",
    "Eastern Standard Time": "America/New_York",
    "GMT Standard Time": "Europe/London",
    "W. Europe Standard Time": "Europe/Berlin",
    "Romance Standard Time": "Europe/Paris",
    "Central Europe Standard Time": "Europe/Budapest",
    "AUS Eastern Standard Time": "Australia/Sydney",
    "UTC": "UTC",
}


class LauncherError(RuntimeError):
    """启动器统一业务异常。"""


def now_iso() -> str:
    """返回带本地时区的 ISO8601 时间戳。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def ensure_dir(path: Path) -> Path:
    """确保目录存在并返回其 Path。"""
    path.mkdir(parents=True, exist_ok=True)
    return path


def is_tcp_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    """检测本机或指定主机的 TCP 端口是否已监听。"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def is_pid_running(pid: int | None) -> bool:
    """检测指定 PID 进程是否仍在运行。"""
    if not pid or pid <= 0:
        return False
    if psutil is not None:
        try:
            proc = psutil.Process(pid)
            return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except Exception:
            return False

    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def wait_for_port(
    host: str,
    port: int,
    timeout_sec: float = 10.0,
    pid: int | None = None,
    interval: float = 0.2,
) -> bool:
    """等待端口就绪；若绑定 PID 提前退出则立刻返回 False。"""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if is_tcp_port_open(host, port, timeout=0.35):
            return True
        if pid is not None and not is_pid_running(pid):
            return False
        time.sleep(interval)
    return is_tcp_port_open(host, port, timeout=0.35)


def terminate_pid(pid: int, include_tree: bool = True) -> bool:
    """结束指定进程（默认连同子进程树一起清理）。"""
    if not is_pid_running(pid):
        return False

    if os.name == "nt":
        args = ["taskkill", "/PID", str(pid), "/F"]
        if include_tree:
            args.insert(3, "/T")
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0 or not is_pid_running(pid)

    if psutil is not None:
        try:
            proc = psutil.Process(pid)
            targets = proc.children(recursive=True) if include_tree else []
            targets.append(proc)
            for item in targets:
                try:
                    item.terminate()
                except Exception:
                    pass
            _, alive = psutil.wait_procs(targets, timeout=3)
            for item in alive:
                try:
                    item.kill()
                except Exception:
                    pass
            return True
        except Exception:
            return False

    try:
        os.kill(pid, 15)
        return True
    except OSError:
        return False


def resolve_binary(
    configured: str | None,
    fallback_paths: list[Path],
    exe_names: list[str],
    label: str,
    config_key: str,
) -> Path:
    """解析外部可执行文件路径：优先有效显式路径，其次自动探测默认路径与 PATH。"""
    raw = (configured or "").strip()
    is_placeholder = not raw or raw.lower() == "auto" or "[TARGET_PATH]" in raw

    if not is_placeholder:
        candidate = Path(os.path.expandvars(raw)).expanduser()
        if not candidate.is_absolute():
            candidate = (PROJECT_ROOT / candidate).resolve()
        if candidate.is_file() or (os.name == "nt" and os.path.exists(candidate)):
            return candidate
        raise LauncherError(
            f"未找到 {label} 可执行文件：{candidate}（请检查 config/accounts.yaml 中的 {config_key}）"
        )

    for path in fallback_paths:
        if path.is_file() or (os.name == "nt" and os.path.exists(path)):
            return path

    for exe in exe_names:
        found = shutil.which(exe)
        if found:
            return Path(found)

    hint = " 或放入项目 ./bin/mihomo.exe" if label == "Mihomo" else ""
    raise LauncherError(
        f"未检测到 {label} 可执行文件。请在 config/accounts.yaml 中配置 {config_key}{hint}。"
    )


def get_windows_timezone_iana() -> tuple[str | None, str | None]:
    """返回 (Windows 时区名, 近似映射的 IANA 时区名)。"""
    if os.name != "nt":
        return None, os.environ.get("TZ")

    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
        ) as key:
            win_tz, _ = winreg.QueryValueEx(key, "TimeZoneKeyName")
            win_tz_str = str(win_tz).strip()
            return win_tz_str, WINDOWS_TZ_TO_IANA.get(win_tz_str)
    except Exception:
        return None, None


def detect_local_system_proxy() -> dict[str, Any]:
    """自动探测本机当前活跃的本地代理（优先 Windows 系统代理注册表，其次常见本地端口）。"""
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ) as key:
                enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
                if int(enabled) == 1 and server:
                    raw = str(server).strip()
                    # 兼容 "http=127.0.0.1:7897;https=127.0.0.1:7897" 或 "127.0.0.1:47897"
                    picked = raw
                    if ";" in raw:
                        for part in raw.split(";"):
                            part = part.strip()
                            if part.lower().startswith(("http=", "https=")):
                                picked = part.split("=", 1)[1].strip()
                                break
                    if "://" in picked:
                        scheme, rest = picked.split("://", 1)
                    else:
                        scheme, rest = "http", picked
                    if ":" in rest:
                        host, port_s = rest.rsplit(":", 1)
                        if port_s.isdigit():
                            port = int(port_s)
                            return {
                                "ok": True,
                                "scheme": "socks5" if "socks" in scheme.lower() else "http",
                                "host": host.strip() or "127.0.0.1",
                                "port": port,
                                "source": "Windows 系统代理",
                                "reachable": is_tcp_port_open(host.strip() or "127.0.0.1", port, timeout=0.25),
                            }
        except Exception:
            pass

    for port, label in (
        (47897, "Clash Verge"),
        (7897, "Clash Verge"),
        (7890, "Clash / Mihomo"),
        (10808, "V2Ray / Sing-box"),
        (10809, "V2Ray HTTP"),
    ):
        if is_tcp_port_open("127.0.0.1", port, timeout=0.2):
            return {
                "ok": True,
                "scheme": "http",
                "host": "127.0.0.1",
                "port": port,
                "source": f"本机监听 ({label})",
                "reachable": True,
            }

    return {"ok": False, "scheme": "http", "host": "127.0.0.1", "port": 7897, "source": "", "reachable": False}


def tail_file(path: Path, max_lines: int = 15) -> str:
    """读取日志末尾若干行，用于进程异常退出诊断。"""
    if not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
    except OSError:
        return ""


class StateStore:
    """每账号独立的 JSON 运行时状态存储（原子写入）。"""

    def __init__(self, runtime_dir: Path) -> None:
        self.runtime_dir = runtime_dir
        self.state_dir = ensure_dir(runtime_dir / "state")

    def _path(self, account_id: str) -> Path:
        return self.state_dir / f"{account_id}.json"

    def load(self, account_id: str) -> dict[str, Any]:
        path = self._path(account_id)
        if not path.is_file():
            return {
                "account_id": account_id,
                "mihomo": None,
                "last_check": None,
                "apps": [],
                "kill_events": [],
            }
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("account_id", account_id)
                data.setdefault("mihomo", None)
                data.setdefault("last_check", None)
                data.setdefault("apps", [])
                data.setdefault("kill_events", [])
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {
            "account_id": account_id,
            "mihomo": None,
            "last_check": None,
            "apps": [],
            "kill_events": [],
        }

    def save(self, account_id: str, data: dict[str, Any]) -> None:
        path = self._path(account_id)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, path)

    def set_mihomo(self, account_id: str, info: dict[str, Any] | None) -> None:
        state = self.load(account_id)
        state["mihomo"] = info
        self.save(account_id, state)

    def set_last_check(self, account_id: str, check: dict[str, Any]) -> None:
        state = self.load(account_id)
        state["last_check"] = check
        self.save(account_id, state)

    def append_kill_event(
        self,
        account_id: str,
        event: dict[str, Any],
        max_items: int = 20,
    ) -> None:
        """记录主动熔断（Kill Switch）事件。"""
        state = self.load(account_id)
        events = list(state.get("kill_events") or [])
        events.insert(0, event)
        state["kill_events"] = events[:max_items]
        self.save(account_id, state)

    def clear_kill_events(self, account_id: str) -> None:
        """清空指定账号的熔断历史记录。"""
        state = self.load(account_id)
        state["kill_events"] = []
        self.save(account_id, state)

    def add_app(self, account_id: str, app_record: dict[str, Any]) -> None:
        state = self.load(account_id)
        apps = [
            item
            for item in state.get("apps", [])
            if item.get("pid") != app_record.get("pid")
            and (
                not item.get("pid")
                or is_pid_running(int(item["pid"]))
                or item.get("container_name")
            )
        ]
        apps.append(app_record)
        state["apps"] = apps
        self.save(account_id, state)

    def prune_dead_apps(self, account_id: str) -> dict[str, Any]:
        state = self.load(account_id)
        changed = False

        mihomo = state.get("mihomo")
        if mihomo and not is_pid_running(mihomo.get("pid")):
            state["mihomo"] = None
            changed = True

        alive_apps: list[dict[str, Any]] = []
        for item in state.get("apps", []):
            pid = item.get("pid")
            if pid and is_pid_running(int(pid)):
                alive_apps.append(item)
            elif item.get("container_name") and not pid:
                alive_apps.append(item)
            else:
                changed = True

        if changed:
            state["apps"] = alive_apps
            self.save(account_id, state)
        return state
