"""通用工具：状态存储、Windows 进程管理、端口检测、二进制路径解析与时区比对。"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover - 无 psutil 时自动降级
    psutil = None

if getattr(sys, "frozen", False):
    # PyInstaller 冻结便携版：将 PROJECT_ROOT 指向可执行文件所在目录（与 config/、bin/、runtime/ 同级）
    PROJECT_ROOT = Path(sys.executable).resolve().parent
else:
    PROJECT_ROOT = Path(__file__).resolve().parent.parent

# 常见 Windows TimeZoneKeyName 到 IANA 时区的映射，用于启动前时区一致性提示与门禁
WINDOWS_TZ_TO_IANA: dict[str, str] = {
    "China Standard Time": "Asia/Shanghai",
    "Taipei Standard Time": "Asia/Taipei",
    "Singapore Standard Time": "Asia/Singapore",
    "Tokyo Standard Time": "Asia/Tokyo",
    "Korea Standard Time": "Asia/Seoul",
    "Pacific Standard Time": "America/Los_Angeles",
    "US Mountain Standard Time": "America/Phoenix",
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

# IANA 时区 -> (Windows TimeZoneKeyName, Windows 设置中文显示名)
IANA_TO_WINDOWS_TZ: dict[str, tuple[str, str]] = {
    "asia/shanghai": ("China Standard Time", "(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐"),
    "asia/chongqing": ("China Standard Time", "(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐"),
    "asia/hong_kong": ("China Standard Time", "(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐"),
    "asia/taipei": ("Taipei Standard Time", "(UTC+08:00) 台北"),
    "asia/singapore": ("Singapore Standard Time", "(UTC+08:00) 吉隆坡，新加坡"),
    "asia/tokyo": ("Tokyo Standard Time", "(UTC+09:00) 大阪，札幌，东京"),
    "asia/seoul": ("Korea Standard Time", "(UTC+09:00) 首尔"),
    "america/los_angeles": ("Pacific Standard Time", "(UTC-08:00) 太平洋时间 (美国和加拿大)"),
    "america/vancouver": ("Pacific Standard Time", "(UTC-08:00) 太平洋时间 (美国和加拿大)"),
    "america/phoenix": ("US Mountain Standard Time", "(UTC-07:00) 亚利桑那"),
    "america/denver": ("Mountain Standard Time", "(UTC-07:00) 山地时间 (美国和加拿大)"),
    "america/chicago": ("Central Standard Time", "(UTC-06:00) 中部时间 (美国和加拿大)"),
    "america/new_york": ("Eastern Standard Time", "(UTC-05:00) 东部时间 (美国和加拿大)"),
    "america/toronto": ("Eastern Standard Time", "(UTC-05:00) 东部时间 (美国和加拿大)"),
    "america/detroit": ("Eastern Standard Time", "(UTC-05:00) 东部时间 (美国和加拿大)"),
    "europe/london": ("GMT Standard Time", "(UTC+00:00) 都柏林，爱丁堡，里斯本，伦敦"),
    "europe/dublin": ("GMT Standard Time", "(UTC+00:00) 都柏林，爱丁堡，里斯本，伦敦"),
    "europe/berlin": ("W. Europe Standard Time", "(UTC+01:00) 阿姆斯特丹，柏林，伯尔尼，罗马，斯德哥尔摩，维也纳"),
    "europe/amsterdam": ("W. Europe Standard Time", "(UTC+01:00) 阿姆斯特丹，柏林，伯尔尼，罗马，斯德哥尔摩，维也纳"),
    "europe/zurich": ("W. Europe Standard Time", "(UTC+01:00) 阿姆斯特丹，柏林，伯尔尼，罗马，斯德哥尔摩，维也纳"),
    "europe/paris": ("Romance Standard Time", "(UTC+01:00) 布鲁塞尔，哥本哈根，马德里，巴黎"),
    "europe/budapest": ("Central Europe Standard Time", "(UTC+01:00) 贝尔格莱德，布拉迪斯拉发，布达佩斯，卢布尔雅那，布拉格"),
    "australia/sydney": ("AUS Eastern Standard Time", "(UTC+10:00) 堪培拉，墨尔本，悉尼"),
    "utc": ("UTC", "(UTC) 协调世界时"),
    "etc/utc": ("UTC", "(UTC) 协调世界时"),
}

# 常见出口国家码 -> 默认 (浏览器语言, 系统 Locale)，用于自动锁定时同步对齐语言
COUNTRY_TO_LANGUAGE: dict[str, tuple[str, str]] = {
    "US": ("en-US", "en_US.UTF-8"),
    "GB": ("en-GB", "en_GB.UTF-8"),
    "UK": ("en-GB", "en_GB.UTF-8"),
    "JP": ("ja-JP", "ja_JP.UTF-8"),
    "DE": ("de-DE", "de_DE.UTF-8"),
    "FR": ("fr-FR", "fr_FR.UTF-8"),
    "KR": ("ko-KR", "ko_KR.UTF-8"),
    "SG": ("en-SG", "en_SG.UTF-8"),
    "AU": ("en-AU", "en_AU.UTF-8"),
    "CA": ("en-CA", "en_CA.UTF-8"),
    "TW": ("zh-TW", "zh_TW.UTF-8"),
    "HK": ("zh-HK", "zh_HK.UTF-8"),
    "NL": ("nl-NL", "nl_NL.UTF-8"),
}


def language_for_country(country_code: str | None) -> tuple[str, str] | None:
    """根据国家码返回建议的 (language, locale)。"""
    code = (country_code or "").strip().upper()
    return COUNTRY_TO_LANGUAGE.get(code)


class LauncherError(RuntimeError):
    """启动器统一业务异常。"""


# Anthropic 官方受限/不支持地区（高危封号禁区）
CLAUDE_BLOCKED_COUNTRIES: set[str] = {
    "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "AF", "VE",
}

# Anthropic 官方支持地区（常见主流出口白名单）
CLAUDE_SUPPORTED_COUNTRIES: set[str] = {
    "US", "CA", "GB", "UK", "JP", "SG", "KR", "TW", "AU", "NZ",
    "DE", "FR", "NL", "CH", "SE", "NO", "FI", "DK", "IE", "ES",
    "IT", "PT", "AT", "BE", "PL", "CZ", "RO", "GR", "HU", "BG",
    "HR", "SK", "SI", "LT", "LV", "EE", "LU", "IS", "MT", "CY",
    "BR", "MX", "AR", "CL", "CO", "PE", "UY", "CR", "PA",
    "IN", "ID", "MY", "TH", "VN", "PH", "IL", "AE", "SA", "QA",
    "ZA", "KE", "NG", "EG", "MA", "TR", "UA",
}


def check_claude_region_support(country_code: str | None) -> dict[str, Any]:
    """判定出口国家/地区是否在 Anthropic / Claude 官方支持范围内。"""
    code = (country_code or "").strip().upper()
    if not code or code in ("-", "XX", "T1"):
        return {"code": "", "supported": None, "label": "待检测"}
    if code in CLAUDE_BLOCKED_COUNTRIES:
        return {"code": code, "supported": False, "label": "不支持地区"}
    if code in CLAUDE_SUPPORTED_COUNTRIES:
        return {"code": code, "supported": True, "label": "支持地区"}
    return {"code": code, "supported": True, "label": "待核验地区"}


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
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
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


def resolve_windows_tz_for_iana(iana_tz: str) -> tuple[str | None, str]:
    """根据 IANA 时区名返回 (Windows TimeZoneKeyName, 中文友好显示名)。"""
    key = (iana_tz or "").strip().lower()
    if key in IANA_TO_WINDOWS_TZ:
        return IANA_TO_WINDOWS_TZ[key]
    return None, iana_tz or ""


def is_windows_tz_matching(
    target_iana: str,
    *,
    host_tz: tuple[str | None, str | None] | None = None,
) -> dict[str, Any]:
    """校验当前 Windows 系统时区是否与账号目标 IANA 时区一致（用于 Desktop 硬门禁，可复用已查系统时区）。"""
    win_tz, mapped_iana = host_tz if host_tz is not None else get_windows_timezone_iana()
    expected_win_tz, expected_zh = resolve_windows_tz_for_iana(target_iana)
    target_norm = (target_iana or "").strip().lower()

    if os.name != "nt":
        matched = not mapped_iana or mapped_iana.lower() == target_norm
    elif expected_win_tz and win_tz:
        matched = win_tz.strip().lower() == expected_win_tz.lower()
    elif mapped_iana:
        matched = mapped_iana.strip().lower() == target_norm
    else:
        matched = False

    is_china = bool(win_tz and win_tz.strip().lower() == "china standard time")
    return {
        "ok": matched,
        "current_win_tz": win_tz or "",
        "current_iana": mapped_iana or "",
        "target_iana": target_iana,
        "target_win_tz": expected_win_tz or "",
        "target_zh_label": expected_zh or target_iana,
        "is_host_china": is_china,
        "command": f'tzutil /s "{expected_win_tz}"' if expected_win_tz else "",
    }


def set_windows_timezone_elevated(win_tz_id: str) -> dict[str, Any]:
    """通过 Windows 原生 tzutil 切换本机系统时区（仅允许白名单时区 ID，必要时弹出 UAC）。"""
    if os.name != "nt":
        raise LauncherError("仅支持在 Windows 上自动切换系统时区。")

    allowed = set(WINDOWS_TZ_TO_IANA.keys()) | {v[0] for v in IANA_TO_WINDOWS_TZ.values()}
    tz_clean = (win_tz_id or "").strip()
    if tz_clean not in allowed:
        raise LauncherError(f"不支持或未收录的 Windows 时区 ID：{tz_clean!r}")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    direct = subprocess.run(
        ["tzutil", "/s", tz_clean],
        capture_output=True,
        text=True,
        check=False,
        timeout=6,
        creationflags=creationflags,
    )
    if direct.returncode != 0:
        ret = int(
            ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                "tzutil.exe",
                f'/s "{tz_clean}"',
                None,
                0,
            )
        )
        if ret <= 32:
            raise LauncherError("已取消或未能获取管理员权限，请点击「打开 Windows 时区设置」手动修改。")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            cur_win, _ = get_windows_timezone_iana()
            if cur_win and cur_win.strip().lower() == tz_clean.lower():
                break
            time.sleep(0.25)

    cur_win, cur_iana = get_windows_timezone_iana()
    ok = bool(cur_win and cur_win.strip().lower() == tz_clean.lower())
    return {
        "ok": ok,
        "current_win_tz": cur_win or "",
        "current_iana": cur_iana or "",
        "target_win_tz": tz_clean,
    }


def open_windows_timezone_settings() -> None:
    """打开 Windows 系统「日期和时间 / 时区」设置页。"""
    if os.name != "nt":
        raise LauncherError("仅支持在 Windows 上打开系统时区设置。")
    os.startfile("ms-settings:dateandtime")  # type: ignore[attr-defined]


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
                                "reachable": is_tcp_port_open(host.strip() or "127.0.0.1", port, timeout=0.06),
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
        if is_tcp_port_open("127.0.0.1", port, timeout=0.05):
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


_STATE_THREAD_LOCKS_GUARD = threading.Lock()
_STATE_THREAD_LOCKS: dict[str, threading.RLock] = {}


def _get_state_thread_lock(lock_key: str) -> threading.RLock:
    with _STATE_THREAD_LOCKS_GUARD:
        lk = _STATE_THREAD_LOCKS.get(lock_key)
        if lk is None:
            lk = threading.RLock()
            _STATE_THREAD_LOCKS[lock_key] = lk
        return lk


class StateStore:
    """每账号独立的 JSON 运行时状态存储（线程锁 + 跨进程文件锁 + 原子替换）。"""

    def __init__(self, runtime_dir: Path) -> None:
        self.runtime_dir = runtime_dir
        self.state_dir = ensure_dir(runtime_dir / "state")

    def _path(self, account_id: str) -> Path:
        return self.state_dir / f"{account_id}.json"

    def _lock_path(self, account_id: str) -> Path:
        return self.state_dir / f"{account_id}.lock"

    @contextlib.contextmanager
    def _account_lock(self, account_id: str, timeout_sec: float = 5.0) -> Iterator[None]:
        """同时加进程内可重入线程锁与跨进程文件锁，防止并发读写互相覆盖。"""
        lock_file = self._lock_path(account_id)
        tlock = _get_state_thread_lock(str(lock_file.resolve()))
        with tlock:
            fp = None
            locked = False
            try:
                fp = lock_file.open("a+b")
                if os.name == "nt":
                    import msvcrt

                    deadline = time.monotonic() + timeout_sec
                    while True:
                        try:
                            fp.seek(0)
                            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                break
                            time.sleep(0.015)
                else:
                    import fcntl  # type: ignore

                    fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
                    locked = True
            except OSError:
                pass
            try:
                yield
            finally:
                if fp is not None:
                    if locked:
                        try:
                            if os.name == "nt":
                                import msvcrt

                                fp.seek(0)
                                msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
                            else:
                                import fcntl  # type: ignore

                                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
                    try:
                        fp.close()
                    except OSError:
                        pass

    def _load_unlocked(self, account_id: str) -> dict[str, Any]:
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

    def _save_unlocked(self, account_id: str, data: dict[str, Any]) -> None:
        path = self._path(account_id)
        tmp = path.with_name(f"{path.stem}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, path)

    def load(self, account_id: str) -> dict[str, Any]:
        with self._account_lock(account_id):
            return self._load_unlocked(account_id)

    def save(self, account_id: str, data: dict[str, Any]) -> None:
        with self._account_lock(account_id):
            self._save_unlocked(account_id, data)

    def update(self, account_id: str, mutator: Callable[[dict[str, Any]], Any]) -> dict[str, Any]:
        """在账号互斥锁内原子执行 read-modify-write，彻底避免并发覆盖。"""
        with self._account_lock(account_id):
            state = self._load_unlocked(account_id)
            mutator(state)
            self._save_unlocked(account_id, state)
            return state

    def set_mihomo(self, account_id: str, info: dict[str, Any] | None) -> None:
        self.update(account_id, lambda st: st.__setitem__("mihomo", info))

    def set_last_check(self, account_id: str, check: dict[str, Any]) -> None:
        self.update(account_id, lambda st: st.__setitem__("last_check", check))

    def append_kill_event(
        self,
        account_id: str,
        event: dict[str, Any],
        max_items: int = 20,
    ) -> None:
        """记录主动熔断（Kill Switch）事件。"""
        def _mut(state: dict[str, Any]) -> None:
            events = list(state.get("kill_events") or [])
            events.insert(0, event)
            state["kill_events"] = events[:max_items]

        self.update(account_id, _mut)

    def clear_kill_events(self, account_id: str) -> None:
        """清空指定账号的熔断历史记录。"""
        self.update(account_id, lambda st: st.__setitem__("kill_events", []))

    @staticmethod
    def _empty_guard_bucket() -> dict[str, int]:
        return {
            "direct_leaks": 0,
            "ip_drifts": 0,
            "egress_checks": 0,
            "kill_blocks": 0,
        }

    @classmethod
    def _normalize_guard_stats(cls, state: dict[str, Any]) -> dict[str, Any]:
        raw = state.get("guard_stats") if isinstance(state.get("guard_stats"), dict) else {}
        today_str = datetime.now().strftime("%Y-%m-%d")
        total = {**cls._empty_guard_bucket(), **(raw.get("total") or {})}
        if raw.get("today_date") == today_str:
            today = {**cls._empty_guard_bucket(), **(raw.get("today") or {})}
        else:
            today = cls._empty_guard_bucket()
        return {
            "today_date": today_str,
            "today": {k: int(v or 0) for k, v in today.items()},
            "total": {k: int(v or 0) for k, v in total.items()},
        }

    def get_guard_stats(
        self,
        account_id: str,
        state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """返回该账号今日（按本地日期自动归零）与累计的真实守护统计（可复用已加载的 state 免重复读盘）。"""
        return self._normalize_guard_stats(state if state is not None else self.load(account_id))

    def increment_guard_stats(
        self,
        account_id: str,
        *,
        direct_leaks: int = 0,
        ip_drifts: int = 0,
        egress_checks: int = 0,
        kill_blocks: int = 0,
    ) -> dict[str, Any]:
        """原子累加该账号的今日与累计真实守护统计。"""
        result_holder: dict[str, Any] = {}

        def _mut(state: dict[str, Any]) -> None:
            stats = self._normalize_guard_stats(state)
            deltas = {
                "direct_leaks": int(direct_leaks),
                "ip_drifts": int(ip_drifts),
                "egress_checks": int(egress_checks),
                "kill_blocks": int(kill_blocks),
            }
            for key, inc in deltas.items():
                if inc > 0:
                    stats["today"][key] = int(stats["today"].get(key, 0)) + inc
                    stats["total"][key] = int(stats["total"].get(key, 0)) + inc
            state["guard_stats"] = stats
            result_holder["stats"] = stats

        self.update(account_id, _mut)
        return result_holder["stats"]

    @staticmethod
    def _is_app_item_alive(item: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        """判断应用监管记录是否仍存活：兼容 Start.exe 退出但沙盒内目标进程仍运行的场景。"""
        pid = item.get("pid")
        raw_sb_pids = item.get("sandbox_pids") or []
        alive_sb_pids = [int(p) for p in raw_sb_pids if p and is_pid_running(int(p))]

        if pid and is_pid_running(int(pid)):
            if raw_sb_pids and len(alive_sb_pids) != len(raw_sb_pids):
                updated = dict(item)
                updated["sandbox_pids"] = alive_sb_pids
                return True, updated
            return True, item

        if alive_sb_pids:
            updated = dict(item)
            updated["pid"] = alive_sb_pids[0]
            updated["sandbox_pids"] = alive_sb_pids
            return True, updated

        if item.get("container_name") and not pid:
            return True, item

        return False, item

    def add_app(self, account_id: str, app_record: dict[str, Any]) -> None:
        def _mut(state: dict[str, Any]) -> None:
            new_pid = app_record.get("pid")
            new_kind = app_record.get("kind")
            apps: list[dict[str, Any]] = []
            for item in state.get("apps", []):
                if not isinstance(item, dict):
                    continue
                if new_pid and item.get("pid") == new_pid and item.get("kind") == new_kind:
                    continue
                alive, updated = self._is_app_item_alive(item)
                if alive:
                    apps.append(updated)
            apps.append(app_record)
            state["apps"] = apps

        self.update(account_id, _mut)

    def prune_dead_apps(self, account_id: str) -> dict[str, Any]:
        with self._account_lock(account_id):
            state = self._load_unlocked(account_id)
            changed = False

            mihomo = state.get("mihomo")
            if mihomo and not is_pid_running(mihomo.get("pid")):
                state["mihomo"] = None
                changed = True

            alive_apps: list[dict[str, Any]] = []
            for item in state.get("apps", []):
                if not isinstance(item, dict):
                    changed = True
                    continue
                alive, updated = self._is_app_item_alive(item)
                if alive:
                    if updated is not item:
                        changed = True
                    alive_apps.append(updated)
                else:
                    changed = True

            if changed:
                state["apps"] = alive_apps
                self._save_unlocked(account_id, state)
            return state
