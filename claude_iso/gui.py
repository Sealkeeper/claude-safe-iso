"""Windows 本地多账号 Claude 隔离启动器 — PySide6 QtWebEngine + QWebChannel 现代桌面客户端。"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable

import yaml
from PySide6.QtCore import QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QLabel,
    QMainWindow,
    QMenu,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .cdp_guard import get_cdp_guard_status, stop_cdp_timezone_guard
from .clash_import import (
    discover_clash_verge_profiles,
    get_clash_verge_dir,
    import_clash_node_to_account,
    mask_server_hint,
    remove_relay_fallback,
)
from .config import (
    ACCENT_COLOR_PALETTE,
    AccountConfig,
    AppConfig,
    ConfigError,
    account_env_prefix,
    init_config_files,
    load_config,
)
from .config_editor import (
    delete_account_profile,
    parse_proxy_string,
    read_account_secret_values,
    save_account_profile,
    save_global_settings,
    update_account_fields,
)
from .launchers import (
    build_browser_spec,
    build_claude_code_docker_spec,
    build_claude_code_native_spec,
    build_claude_code_wsl_spec,
    build_claude_desktop_spec,
    build_docker_image,
    execute_launch,
    resolve_chrome_bin,
    resolve_claude_desktop_bin,
    resolve_edge_bin,
)
from .mihomo import build_mihomo_config, get_mihomo_status, resolve_mihomo_bin, start_mihomo, stop_mihomo
from .monitor import (
    AccountAudit,
    collect_all_audits,
    discover_account_pids,
    enforce_kill_switch,
    snapshot_processes,
)
from .profile_ops import (
    archive_and_reset_account_profile,
    list_profile_archives,
    purge_account_local_data,
    restore_profile_archive,
)
from .sandboxie import (
    detect_sandboxie,
    ensure_sandboxie_box,
    list_sandboxie_box_pids,
    render_sandboxie_section,
    terminate_sandboxie_box,
    verify_box_process_containment,
)
from .updater import check_for_updates, perform_one_click_update
from .utils import (
    PROJECT_ROOT,
    LauncherError,
    StateStore,
    check_claude_region_support,
    detect_local_system_proxy,
    get_windows_timezone_iana,
    is_windows_tz_matching,
    language_for_country,
    now_iso,
    open_windows_timezone_settings,
    set_windows_timezone_elevated,
    terminate_pid,
)
from .verifier import check_timezone_status, check_windows_timezone_notice, verify_account_egress

UI_DIR = Path(__file__).resolve().parent / "ui"


def create_app_icon() -> QIcon:
    """加载或动态绘制客户端高分图标。"""
    bundle_root = Path(getattr(sys, "_MEIPASS", PROJECT_ROOT))
    for ico_file in (
        bundle_root / "assets" / "claude-iso.ico",
        PROJECT_ROOT / "assets" / "claude-iso.ico",
    ):
        if ico_file.is_file():
            return QIcon(str(ico_file))

    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor("#161e29"))
    painter.setPen(QPen(QColor("#d97757"), 3))
    painter.drawRoundedRect(4, 4, 56, 56, 14, 14)
    painter.setPen(QPen(QColor("#60a5fa"), 3))
    painter.drawLine(18, 34, 32, 22)
    painter.setPen(QPen(QColor("#34d399"), 3))
    painter.drawLine(32, 22, 46, 38)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#d97757"))
    painter.drawEllipse(12, 28, 12, 12)
    painter.setBrush(QColor("#60a5fa"))
    painter.drawEllipse(26, 16, 12, 12)
    painter.setBrush(QColor("#34d399"))
    painter.drawEllipse(40, 32, 12, 12)
    painter.end()
    return QIcon(pix)


class TaskWorker(QObject):
    """通用后台线程（daemon Thread + Qt 队列信号），避免阻塞 UI 且彻底杜绝退出期 QThread 销毁崩溃。"""

    succeeded = Signal(object)
    failed = Signal(str)
    finished = Signal()

    def __init__(self, fn: Callable[[], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._fn = fn
        self._thread: threading.Thread | None = None
        self._cancelled = False

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def isRunning(self) -> bool:  # noqa: N802
        return self._thread is not None and self._thread.is_alive()

    def cancel(self) -> None:
        self._cancelled = True

    def wait(self, timeout_ms: int = 1000) -> bool:
        if self._thread is None or not self._thread.is_alive():
            return True
        self._thread.join(timeout=max(0.0, timeout_ms / 1000.0))
        return not self._thread.is_alive()

    def _run(self) -> None:
        try:
            result = self._fn()
        except Exception as exc:  # noqa: BLE001
            if not self._cancelled:
                try:
                    self.failed.emit(str(exc))
                except RuntimeError:
                    pass
        else:
            if not self._cancelled:
                try:
                    self.succeeded.emit(result)
                except RuntimeError:
                    pass
        finally:
            try:
                self.finished.emit()
            except RuntimeError:
                pass


def _audit_to_dict(audit: AccountAudit) -> dict[str, Any]:
    return {
        "account_id": audit.account_id,
        "display_name": audit.display_name,
        "enabled": audit.enabled,
        "timezone": audit.timezone,
        "language": audit.language,
        "mihomo_port": audit.mihomo_port,
        "mihomo_running": audit.mihomo_running,
        "mihomo_pid": audit.mihomo_pid,
        "expected_ip": audit.expected_ip,
        "last_check": audit.last_check,
        "app_proc_summary": audit.app_proc_summary,
        "docker_running": audit.docker_running,
        "proxied_tcp_count": audit.proxied_tcp_count,
        "tun_fake_ip_count": audit.tun_fake_ip_count,
        "mdns_udp_count": audit.mdns_udp_count,
        "has_critical_leak": audit.has_critical_leak,
        "mihomo_controller_ok": audit.mihomo_controller_ok,
        "mihomo_selected_proxy": audit.mihomo_selected_proxy,
        "mihomo_connections": audit.mihomo_connections,
        "relay_pool_now": audit.relay_pool_now,
        "sandbox_mode": audit.sandbox_mode,
        "sandbox_active": audit.sandbox_active,
        "sandbox_verified": audit.sandbox_verified,
        "sandbox_box_pids": audit.sandbox_box_pids,
        "sandbox_escape_pids": audit.sandbox_escape_pids,
        "sandbox_warnings": [f.__dict__ for f in audit.sandbox_warnings],
        "cdp_guard": audit.cdp_guard,
        "kill_events": audit.kill_events,
        "last_kill_event": audit.last_kill_event,
        "tcp_leaks": [f.__dict__ for f in audit.tcp_leaks],
        "udp_leaks": [f.__dict__ for f in audit.udp_leaks],
        "tun_warnings": [f.__dict__ for f in audit.tun_warnings],
        "mihomo_warnings": [f.__dict__ for f in audit.mihomo_warnings],
        "all_findings": [f.__dict__ for f in audit.all_findings],
    }


class DesktopBridge(QObject):
    """PySide6 ↔ Web UI 双向桥接对象（零开放端口，纯本地 QWebChannel 通信）。"""

    stateUpdated = Signal(str)
    auditTicked = Signal(str)
    configChanged = Signal()
    logAppended = Signal(str)
    actionFinished = Signal(str)

    def __init__(
        self,
        parent_window: QMainWindow | None,
        config_path: Path | None = None,
        secrets_path: Path | None = None,
        auto_monitor: bool = True,
    ) -> None:
        super().__init__(parent_window)
        self._window = parent_window
        self._config_path_override = config_path
        self._secrets_path_override = secrets_path
        self._workers: set[TaskWorker] = set()
        self._audit_busy = False
        self._is_shutdown = False
        self._auto_monitor = auto_monitor
        self._audits_by_id: dict[str, AccountAudit] = {}
        self._audited_at: str = "-"
        self._detected_cache: dict[str, dict[str, Any]] | None = None
        self._secrets_cache: tuple[float, dict[str, str]] | None = None
        self._archives_cache: tuple[int, dict[str, list[dict[str, Any]]]] | None = None
        self._last_state_sig: str = ""

        self._ensure_initial_config()
        self.app_cfg = load_config(
            config_path=self._config_path_override,
            secrets_path=self._secrets_path_override,
        )
        self.state_store = StateStore(self.app_cfg.global_cfg.runtime_dir)

        self.monitor_timer = QTimer(self)
        self.monitor_timer.setInterval(3000)
        self.monitor_timer.timeout.connect(lambda: self.triggerAudit(False, True))

        self.watchdog_timer = QTimer(self)
        self.watchdog_timer.setInterval(self._next_watchdog_interval_ms())
        self.watchdog_timer.timeout.connect(self._run_ip_watchdog_tick)

        if auto_monitor:
            # 异步预热环境探测，绝不在 UI 主线程同步扫磁盘与注册表
            QTimer.singleShot(50, self._refresh_detected_async)
            self.monitor_timer.start()
            self.watchdog_timer.start()
            QTimer.singleShot(1500, lambda: self.triggerAudit(False, True))

    def _ensure_initial_config(self) -> None:
        if self._config_path_override is not None:
            return
        cfg_file = PROJECT_ROOT / "config" / "accounts.yaml"
        if not cfg_file.is_file():
            init_config_files(base_dir=PROJECT_ROOT, force=False)

    def _emit_log(self, level: str, message: str) -> None:
        ts = now_iso().split("T")[-1][:8]
        self.logAppended.emit(json.dumps({"ts": ts, "level": level, "message": message}, ensure_ascii=False))

    def _run_async(
        self,
        fn: Callable[[], Any],
        on_success: Callable[[Any], None],
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        worker = TaskWorker(fn, self)
        self._workers.add(worker)

        def _cleanup() -> None:
            self._workers.discard(worker)
            worker.deleteLater()

        worker.succeeded.connect(on_success)
        worker.failed.connect(on_error or (lambda err: self._emit_log("ERROR", err)))
        worker.finished.connect(_cleanup)
        worker.start()

    def _read_secrets_map_cached(self) -> dict[str, str]:
        """按文件 mtime 缓存 secrets.env，避免 build_state_dict 为每个账号反复读盘。"""
        from .config import parse_env_file

        sec_path = self.app_cfg.secrets_path
        try:
            mtime = sec_path.stat().st_mtime if sec_path.is_file() else -1.0
        except OSError:
            mtime = -1.0
        if self._secrets_cache is not None and self._secrets_cache[0] == mtime:
            return self._secrets_cache[1]
        parsed = parse_env_file(sec_path)
        self._secrets_cache = (mtime, parsed)
        return parsed

    def _list_archives_cached(self, account_id: str) -> list[dict[str, Any]]:
        """按 runtime/archives 目录 mtime 缓存归档列表，避免每 3s 巡检重复扫盘 *.zip。"""
        arc_dir = self.app_cfg.global_cfg.runtime_dir / "archives"
        try:
            mtime_ns = arc_dir.stat().st_mtime_ns if arc_dir.is_dir() else -1
        except OSError:
            mtime_ns = -1
        if self._archives_cache is None or self._archives_cache[0] != mtime_ns:
            self._archives_cache = (mtime_ns, {})
        bucket = self._archives_cache[1]
        if account_id not in bucket:
            bucket[account_id] = list_profile_archives(account_id, self.app_cfg.global_cfg)
        return bucket[account_id]

    def _refresh_detected_async(self) -> None:
        """在后台线程探测本机二进制与系统代理，完成后静默刷新界面。"""
        if self._is_shutdown:
            return

        def _done(det: dict[str, dict[str, Any]]) -> None:
            self._detected_cache = det
            if not self._is_shutdown:
                self._push_state()

        self._run_async(lambda: self._detect_binaries(force=True), _done, lambda _: None)

    def _detect_binaries(self, force: bool = False) -> dict[str, dict[str, Any]]:
        """探测本机二进制与系统代理（带内存缓存，绝不在 UI 主线程解析大 YAML）。"""
        if self._detected_cache is not None and not force:
            return self._detected_cache

        g = self.app_cfg.global_cfg
        probes = {
            "mihomo": lambda: resolve_mihomo_bin(g),
            "desktop": lambda: resolve_claude_desktop_bin(g),
            "chrome": lambda: resolve_chrome_bin(g),
            "edge": lambda: resolve_edge_bin(g),
        }
        out: dict[str, dict[str, Any]] = {}
        for key, fn in probes.items():
            try:
                p = fn()
                out[key] = {"ok": True, "name": p.name, "path": str(p)}
            except LauncherError:
                out[key] = {"ok": False, "name": "", "path": ""}

        sb = detect_sandboxie(g)
        out["sandboxie"] = {
            "ok": sb["installed"],
            "name": Path(sb["start_exe"]).name if sb["start_exe"] else "",
            "path": sb["start_exe"],
            "ini_path": sb["ini_path"],
            "installer_path": sb["installer_path"],
            "drv_running": sb.get("drv_running", False),
            "svc_running": sb.get("svc_running", False),
            "driver_healthy": sb.get("driver_healthy", False),
            "driver_detail": sb.get("driver_detail", ""),
        }
        # 仅做微秒级目录探测，真正解析 270+ 节点推迟到点击「从 Clash Verge 选节点」时执行
        cv_dir = get_clash_verge_dir()
        out["clash_verge"] = {
            "ok": cv_dir.is_dir() and (cv_dir / "profiles").is_dir(),
        }
        out["local_proxy"] = detect_local_system_proxy()
        self._detected_cache = out
        return out

    @staticmethod
    def _summarize_missing_secrets(acc: AccountConfig) -> tuple[bool, list[str], str]:
        """将未解析变量与占位字段转译为易懂中文提示和首个待填输入框 ID。"""
        label_map = (
            ("relay.server", ("中转服务器地址", "f_relay_server")),
            ("relay.password", ("中转密码", "f_relay_password")),
            ("relay.uuid", ("中转 UUID", "f_relay_uuid")),
            ("relay.username", ("中转用户名", "f_relay_username")),
            ("exit.server", ("静态住宅主机/IP", "f_exit_server")),
            ("exit.username", ("静态住宅用户名", "f_exit_user")),
            ("exit.password", ("静态住宅密码", "f_exit_pass")),
            ("RELAY_SERVER", ("中转服务器地址", "f_relay_server")),
            ("RELAY_PASSWORD", ("中转密码", "f_relay_password")),
            ("RELAY_UUID", ("中转 UUID", "f_relay_uuid")),
            ("EXIT_SERVER", ("静态住宅主机/IP", "f_exit_server")),
            ("EXIT_USER", ("静态住宅用户名", "f_exit_user")),
            ("EXIT_PASS", ("静态住宅密码", "f_exit_pass")),
        )
        labels: list[str] = []
        first_input = ""
        raw_items = [*acc.placeholder_fields, *acc.unresolved_vars]
        for item in raw_items:
            matched = False
            for token, (zh, inp_id) in label_map:
                if token in item:
                    if zh not in labels:
                        labels.append(zh)
                    if not first_input:
                        first_input = inp_id
                    matched = True
                    break
            if not matched and item not in labels:
                labels.append(item)
        return (len(raw_items) == 0), labels, first_input

    def _next_watchdog_interval_ms(self) -> int:
        """为周期 IP 漂移看门狗增加 ±25% 随机抖动，避免固定节拍产生自动化特征。"""
        base = max(15, int(self.app_cfg.global_cfg.ip_watchdog_interval_sec))
        jittered = max(15.0, base * random.uniform(0.85, 1.35))
        return int(jittered * 1000)

    def build_state_dict(self) -> dict[str, Any]:
        g = self.app_cfg.global_cfg
        env_map = self._read_secrets_map_cached()
        host_tz = get_windows_timezone_iana()
        accounts_list: list[dict[str, Any]] = []
        for acc in self.app_cfg.accounts.values():
            st = self.state_store.load(acc.account_id)
            chk = st.get("last_check")
            geo_tz = ((chk or {}).get("purity") or {}).get("geo_timezone") if isinstance(chk, dict) else None
            secrets_ready, missing_labels, first_missing_input = self._summarize_missing_secrets(acc)
            prefix = f"{account_env_prefix(acc.account_id)}_"
            acc_secrets = {
                "relay_server": env_map.get(f"{prefix}RELAY_SERVER", ""),
                "relay_username": env_map.get(f"{prefix}RELAY_USERNAME", ""),
                "relay_password": env_map.get(f"{prefix}RELAY_PASSWORD", ""),
                "relay_uuid": env_map.get(f"{prefix}RELAY_UUID", ""),
                "relay_sni": env_map.get(f"{prefix}RELAY_SNI", ""),
                "exit_server": env_map.get(f"{prefix}EXIT_SERVER", ""),
                "exit_user": env_map.get(f"{prefix}EXIT_USER", ""),
                "exit_pass": env_map.get(f"{prefix}EXIT_PASS", ""),
            }
            fallbacks_view = [
                {
                    "index": idx,
                    "type": fb.get("type"),
                    "port": fb.get("port"),
                    "server_hint": mask_server_hint(str(fb.get("server") or "")),
                    "has_plugin": bool(fb.get("plugin") or fb.get("network")),
                }
                for idx, fb in enumerate(acc.relay_fallbacks)
            ]
            accounts_list.append(
                {
                    "account_id": acc.account_id,
                    "display_name": acc.display_name,
                    "enabled": acc.enabled,
                    "accent_color": acc.accent_color,
                    "secrets_ready": secrets_ready,
                    "missing_labels": missing_labels,
                    "first_missing_input": first_missing_input,
                    "mihomo_port": acc.mihomo_port,
                    "controller_port": acc.controller_port,
                    "cdp_port": acc.cdp_port,
                    "allow_wsl_lan": acc.allow_wsl_lan,
                    "ipv6": acc.ipv6,
                    "expected_exit_ip": acc.expected_exit_ip_display,
                    "expected_country": acc.expected_country or "",
                    "strict_ip_lock": acc.strict_ip_lock,
                    "block_datacenter_ip": acc.block_datacenter_ip,
                    "kill_switch_enabled": acc.kill_switch_enabled,
                    "sandbox_mode": acc.sandbox_mode,
                    "sandbox_name": acc.sandbox_name or f"ClaudeIso_{acc.account_id}",
                    "cdp_timezone_override": acc.cdp_timezone_override,
                    "cdp_guard": get_cdp_guard_status(acc.account_id),
                    "timezone": acc.timezone,
                    "language": acc.language,
                    "locale": acc.locale,
                    "use_relay": acc.use_relay,
                    "relay_label": acc.relay_label,
                    "exit_label": acc.exit_label,
                    "relay_strategy": acc.relay_strategy,
                    "relay": {
                        k: v
                        for k, v in acc.relay.items()
                        if k not in ("password", "uuid", "username", "token", "private-key", "obfs-password")
                    },
                    "relay_fallbacks": fallbacks_view,
                    "exit": {
                        k: v
                        for k, v in acc.exit_proxy.items()
                        if k not in ("password", "username", "uuid", "token", "private-key", "obfs-password")
                    },
                    "browser": acc.browser,
                    "claude_desktop": acc.claude_desktop,
                    "claude_code": acc.claude_code,
                    "secrets": acc_secrets,
                    "last_check": chk,
                    "guard_stats": self.state_store.get_guard_stats(acc.account_id, state=st),
                    "claude_region": check_claude_region_support(
                        (chk.get("loc") if isinstance(chk, dict) and chk.get("loc") else None)
                        or acc.expected_country
                    ),
                    "kill_events": st.get("kill_events") or [],
                    "archives": self._list_archives_cached(acc.account_id),
                    "tz_status": check_timezone_status(
                        acc.timezone,
                        geo_timezone=geo_tz,
                        cdp_override_enabled=acc.cdp_timezone_override,
                        host_tz=host_tz,
                    ),
                    "tz_warning": check_windows_timezone_notice(
                        acc.timezone,
                        geo_timezone=geo_tz,
                        cdp_override_enabled=acc.cdp_timezone_override,
                        host_tz=host_tz,
                    ),
                }
            )

        if self._detected_cache is not None:
            detected = self._detected_cache
        elif self._auto_monitor:
            # 实机首屏绝不阻塞主线程，由后台 _refresh_detected_async 秒级回填
            detected = {
                "mihomo": {"ok": True, "name": "探测中…", "path": ""},
                "desktop": {"ok": False, "name": "", "path": ""},
                "chrome": {"ok": True, "name": "探测中…", "path": ""},
                "edge": {"ok": False, "name": "", "path": ""},
                "sandboxie": {
                    "ok": False,
                    "name": "",
                    "path": "",
                    "ini_path": "",
                    "installer_path": "",
                    "drv_running": True,
                    "svc_running": True,
                    "driver_healthy": True,
                    "driver_detail": "探测中…",
                },
                "clash_verge": {"ok": False},
                "local_proxy": {"ok": False, "scheme": "http", "host": "127.0.0.1", "port": 7897, "source": "", "reachable": False},
            }
        else:
            detected = self._detect_binaries()

        return {
            "version": __version__,
            "palette": list(ACCENT_COLOR_PALETTE),
            "config_path": str(self.app_cfg.config_path),
            "secrets_path": str(self.app_cfg.secrets_path),
            "warnings": self.app_cfg.warnings,
            "audited_at": self._audited_at,
            "detected": detected,
            "global": {
                "mihomo_bin": g.mihomo_bin,
                "chrome_bin": g.chrome_bin,
                "edge_bin": g.edge_bin,
                "claude_desktop_bin": g.claude_desktop_bin,
                "sandboxie_bin": g.sandboxie_bin,
                "sandboxie_ini_path": g.sandboxie_ini_path,
                "browser_proxy_scheme": g.browser_proxy_scheme,
                "docker_image": g.docker_image,
                "strict_ip_lock": g.strict_ip_lock,
                "enable_ip_purity_check": g.enable_ip_purity_check,
                "multi_source_purity": g.multi_source_purity,
                "block_datacenter_ip": g.block_datacenter_ip,
                "docker_block_direct_dns": g.docker_block_direct_dns,
                "kill_switch_enabled": g.kill_switch_enabled,
                "kill_switch_action": g.kill_switch_action,
                "ip_watchdog_interval_sec": g.ip_watchdog_interval_sec,
                "minimize_to_tray": g.minimize_to_tray,
            },
            "accounts": accounts_list,
            "audits": {k: _audit_to_dict(v) for k, v in self._audits_by_id.items()},
        }

    def _adjust_monitor_interval(self) -> None:
        """按是否有活跃隔离应用与窗口可见性自适应调节巡检频率：有应用运行始终 3s，空闲/托盘自动降频省内存。"""
        if not self._auto_monitor:
            return
        has_active_app = any(
            bool(a.app_proc_summary or a.sandbox_box_pids or a.has_critical_leak)
            for a in self._audits_by_id.values()
        )
        win_hidden = self._window is not None and not self._window.isVisible()
        if has_active_app:
            target_ms = 3000
        elif win_hidden:
            target_ms = 25000
        else:
            target_ms = 10000
        if self.monitor_timer.interval() != target_ms:
            self.monitor_timer.setInterval(target_ms)

    def set_window_hidden(self, hidden: bool) -> None:
        """窗口隐藏到托盘时降频并清理渲染缓存，恢复显示时立即切回高频并同步最新状态。"""
        self._adjust_monitor_interval()
        if hidden:
            if os.name == "nt":
                try:
                    import ctypes

                    ctypes.windll.kernel32.SetProcessWorkingSetSize(-1, -1, -1)
                except Exception:
                    pass
        else:
            self._push_state(force=True)
            if self._auto_monitor:
                QTimer.singleShot(120, lambda: self.triggerAudit(False, True))

    def _push_state(self, force: bool = False) -> None:
        # 窗口隐藏在托盘时跳过向不可见 WebView 推送大段 JSON 重绘 DOM，省内存与 CPU
        if self._window is not None and not self._window.isVisible():
            return
        state_dict = self.build_state_dict()
        # 去重签名必须剔除每 3s 必变的 audited_at，仅时间戳变化时只发 8 字节轻量信号
        sig_dict = {k: v for k, v in state_dict.items() if k != "audited_at"}
        sig = json.dumps(sig_dict, ensure_ascii=False)
        if not force and sig == self._last_state_sig:
            self.auditTicked.emit(str(state_dict.get("audited_at") or "-"))
            return
        self._last_state_sig = sig
        self.stateUpdated.emit(json.dumps(state_dict, ensure_ascii=False))

    def _find_free_port(self, start_port: int, exclude: set[int]) -> int:
        from .utils import is_tcp_port_open

        port = start_port
        while port < 60000:
            if port not in exclude and not is_tcp_port_open("127.0.0.1", port, timeout=0.15):
                return port
            port += 1
        raise LauncherError("未找到可用的本地空闲端口。")

    def _auto_reassign_busy_port_if_needed(self, acc: AccountConfig) -> AccountConfig:
        """若账号代理端口被外部非受管程序占用，自动顺延分配空闲端口并持久化，免手动折腾。"""
        from .utils import is_tcp_port_open

        st = get_mihomo_status(acc, self.state_store)
        if st["running"] or not is_tcp_port_open("127.0.0.1", acc.mihomo_port, timeout=0.25):
            return acc

        used: set[int] = set()
        for other in self.app_cfg.accounts.values():
            used.update((other.mihomo_port, other.controller_port, other.cdp_port))

        base = 18891 if acc.mihomo_port < 18800 else acc.mihomo_port + 1
        new_port = self._find_free_port(base, used)
        used.add(new_port)
        new_ctrl = acc.controller_port
        if is_tcp_port_open("127.0.0.1", new_ctrl, timeout=0.15):
            new_ctrl = self._find_free_port(new_port + 10000, used)

        old_port = acc.mihomo_port
        update_account_fields(
            self.app_cfg.config_path,
            self.app_cfg.secrets_path,
            acc.account_id,
            {"mihomo_port": new_port, "controller_port": new_ctrl},
        )
        self.app_cfg = load_config(
            config_path=self._config_path_override,
            secrets_path=self._secrets_path_override,
        )
        new_acc = self.app_cfg.get_account(acc.account_id)
        self._emit_log(
            "WARN",
            f"[{acc.account_id}] 端口 {old_port} 已被本机其他程序占用，已自动切换至空闲端口 {new_port}",
        )
        return new_acc

    def _reload_config(self) -> None:
        self.app_cfg = load_config(
            config_path=self._config_path_override,
            secrets_path=self._secrets_path_override,
        )
        self.state_store = StateStore(self.app_cfg.global_cfg.runtime_dir)
        self._secrets_cache = None
        self._archives_cache = None
        self.watchdog_timer.setInterval(self._next_watchdog_interval_ms())
        self.configChanged.emit()
        self._push_state(force=True)
        if self._auto_monitor:
            self._refresh_detected_async()
        else:
            self._detected_cache = None

    def _run_ip_watchdog_tick(self) -> None:
        """后台 IP 漂移看门狗：仅复核运行中的通道（中立 Cloudflare Trace + 随机抖动），一旦漂移立即触发 Kill Switch。"""
        self.watchdog_timer.setInterval(self._next_watchdog_interval_ms())
        if self._audit_busy:
            return

        def _job() -> list[dict[str, Any]]:
            triggered: list[dict[str, Any]] = []
            for acc in self.app_cfg.accounts.values():
                st = get_mihomo_status(acc, self.state_store)
                if not st["running"]:
                    continue
                res = verify_account_egress(
                    acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    include_purity=False,
                    include_services=False,
                )
                if not res.ok and acc.kill_switch_enabled:
                    existing = self._audits_by_id.get(acc.account_id)
                    if existing is None:
                        existing = AccountAudit(
                            account_id=acc.account_id,
                            display_name=acc.display_name,
                            enabled=acc.enabled,
                            timezone=acc.timezone,
                            language=acc.language,
                            mihomo_port=acc.mihomo_port,
                            mihomo_running=True,
                            mihomo_pid=st.get("pid"),
                            expected_ip=acc.expected_exit_ip_display,
                            last_check=res.to_state_dict(),
                        )
                    else:
                        existing.last_check = res.to_state_dict()
                    ev = enforce_kill_switch(
                        acc,
                        existing,
                        self.app_cfg.global_cfg,
                        self.state_store,
                    )
                    if ev is not None:
                        triggered.append(ev.to_dict())
            return triggered

        def _done(events: list[dict[str, Any]]) -> None:
            for ev in events:
                msg = f"[Kill Switch 熔断] {ev['account_id']} ({ev['trigger']}): {ev['detail']} -> 动作={ev['action']}"
                self._emit_log("BLOCK", msg)
            if events:
                self.triggerAudit(False, True)

        self._run_async(_job, _done, lambda _: None)

    # ------------------------------------------------------------------
    # JS 可调用槽函数
    # ------------------------------------------------------------------
    @Slot(result=str)
    def getBootstrapState(self) -> str:  # noqa: N802
        return json.dumps(self.build_state_dict(), ensure_ascii=False)

    @Slot(bool)
    def setAutoAudit(self, enabled: bool) -> None:  # noqa: N802
        if enabled:
            self.monitor_timer.start()
        else:
            self.monitor_timer.stop()

    @Slot(bool)
    def setIpWatchdog(self, enabled: bool) -> None:  # noqa: N802
        if enabled:
            self.watchdog_timer.start()
        else:
            self.watchdog_timer.stop()

    @Slot(bool, bool)
    def triggerAudit(self, verify_ip: bool, silent: bool) -> None:  # noqa: N802
        if self._audit_busy:
            if verify_ip:
                self.actionFinished.emit(json.dumps({"ok": True, "toast": ""}, ensure_ascii=False))
            return
        self._audit_busy = True
        if not silent:
            self._emit_log("INFO", "正在执行全账号 Netstat 与 Mihomo 链路巡检...")

        def _job() -> list[AccountAudit]:
            return collect_all_audits(
                self.app_cfg,
                self.state_store,
                verify_running_ip=verify_ip,
                enforce_kill=True,
            )

        def _done(audits: list[AccountAudit]) -> None:
            self._audit_busy = False
            self._audits_by_id = {a.account_id: a for a in audits}
            self._audited_at = now_iso().split("T")[-1][:8]
            for a in audits:
                if a.last_kill_event:
                    ev = a.last_kill_event
                    self._emit_log(
                        "BLOCK",
                        f"[Kill Switch 熔断] {ev['account_id']} ({ev['trigger']}): {ev['detail']} -> 动作={ev['action']}",
                    )
            self._adjust_monitor_interval()
            self._push_state()
            if not silent:
                crit = sum(1 for a in audits if a.has_critical_leak)
                msg = (
                    f"发现 {crit} 个账号存在严重公网直连泄露（已按策略触发 Kill Switch）！"
                    if crit
                    else "Netstat 巡检完成：所有受管账号无公网直连泄露。"
                )
                self._emit_log("BLOCK" if crit else "PASS", msg)
                if verify_ip:
                    self.actionFinished.emit(
                        json.dumps({"ok": crit == 0, "toast": msg}, ensure_ascii=False)
                    )

        def _fail(err: str) -> None:
            self._audit_busy = False
            if not silent:
                self._emit_log("ERROR", f"巡检失败：{err}")
            if verify_ip:
                self.actionFinished.emit(json.dumps({"ok": False, "toast": err}, ensure_ascii=False))

        self._run_async(_job, _done, _fail)

    @staticmethod
    def _humanize_proxy_error(raw_reason: str) -> str:
        """将底层 SSL/urllib/网络报错翻译为普通用户一眼能懂的中文提示（原始详情仅留日志抽屉）。"""
        txt = str(raw_reason or "").strip()
        low = txt.lower()
        if not txt:
            return "无法连接当前出口节点，请检查节点是否有效。"
        if "unexpected_eof_while_reading" in low or "eof occurred" in low or "502" in low or "bad gateway" in low:
            return "节点握手后被服务端直接断开（常见于该节点失效、订阅过期、流量用完或密码错误）。"
        if "407" in low or "proxy authentication" in low:
            return "代理账号或密码认证失败，请核对用户名与密码。"
        if "timed out" in low or "timeout" in low or "deadline exceeded" in low:
            return "连接节点超时无响应，建议更换可用节点或调整中转设置。"
        if "certificate_verify_failed" in low or "ssl:" in low:
            return "TLS 加密握手失败，请检查该节点是否误开启/关闭了 TLS。"
        if "10061" in low or "connection refused" in low:
            return "连接被目标服务器或本地通道拒绝，请检查端口是否正确。"
        if "getaddrinfo" in low or "name or service not known" in low or "no address" in low:
            return "节点域名无法解析，请检查服务器地址是否填写正确。"
        if "无法通过代理" in txt and "http" in low:
            return "无法通过当前节点访问检测服务，请更换可用节点后重试。"
        return txt

    def _diagnose_hop_failure(self, eff_acc: AccountConfig, raw_reason: str = "") -> str:
        """出口探测失败时，通过 Mihomo 本地控制器逐跳测速定位故障原因（返回通俗中文提示）。"""
        import urllib.error
        import urllib.request

        st = self.state_store.load(eff_acc.account_id)
        m_info = st.get("mihomo") or {}
        secret = str(m_info.get("controller_secret") or m_info.get("secret") or "")
        ctrl_port = int(m_info.get("controller_port") or eff_acc.controller_port)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _probe_node(proxy_name: str) -> tuple[int | None, int | None]:
            url = (
                f"http://127.0.0.1:{ctrl_port}/proxies/{proxy_name}/delay"
                "?timeout=4500&url=http://www.gstatic.com/generate_204"
            )
            req = urllib.request.Request(url, headers={"Authorization": f"Bearer {secret}"})
            try:
                with opener.open(req, timeout=6) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    val = data.get("delay")
                    return (int(val), 200) if isinstance(val, (int, float)) and val > 0 else (None, 200)
            except urllib.error.HTTPError as exc:
                return None, int(exc.code)
            except Exception:
                return None, None

        if not eff_acc.use_relay:
            _, code = _probe_node(f"exit-{eff_acc.account_id}")
            if code == 503 or "unexpected_eof" in raw_reason.lower():
                return "当前出口节点连接后被服务端断开（该节点可能已失效、订阅过期、流量耗尽或密码错误），请换一个可用节点。"
            if code == 504:
                return "单跳直连当前出口节点超时无响应，请换一个节点，或打开上方「启用中转」再试。"
            return self._humanize_proxy_error(raw_reason)

        relay_ms, relay_code = _probe_node(f"relay-{eff_acc.account_id}")
        if relay_ms is not None:
            return (
                f"第一跳中转正常（{relay_ms}ms），但通过中转连接第 3 步出口节点失败"
                "（常见于国内入口节点不支持海外反拨，建议关闭「启用中转」直连，或换成真正的海外静态住宅代理）。"
            )
        if relay_code == 503:
            return "第一跳中转节点连接后被服务端断开（中转可能已过期或密码失效），请更换中转节点或关闭「启用中转」。"
        return "第一跳中转节点连接超时，请更换第一跳中转节点，或关闭「启用中转」直接测试第 3 步出口。"

    @Slot(str)
    def runAction(self, payload_json: str) -> None:  # noqa: N802
        req = json.loads(payload_json)
        action = str(req.get("action") or "")
        acc_id = str(req.get("account_id") or "")

        def _finish(ok: bool, toast: str, detail: dict[str, Any] | None = None) -> None:
            out: dict[str, Any] = {"ok": ok, "toast": toast, "action": action}
            if detail is not None:
                out["detail"] = detail
            self.actionFinished.emit(json.dumps(out, ensure_ascii=False))
            self.triggerAudit(False, True)

        if action == "stop_all":
            self._emit_log("INFO", "正在停止全部账号的隔离应用与 Mihomo 实例...")

            def _job_stop_all() -> str:
                procs = snapshot_processes()
                sb = detect_sandboxie(self.app_cfg.global_cfg)
                total_apps = 0
                total_m = 0
                for acc in self.app_cfg.accounts.values():
                    stop_cdp_timezone_guard(acc.account_id)
                    st = self.state_store.load(acc.account_id)
                    for app_rec in st.get("apps") or []:
                        if isinstance(app_rec, dict) and app_rec.get("cdp_guard_pid"):
                            terminate_pid(int(app_rec["cdp_guard_pid"]), include_tree=True)
                    _, app_pids = discover_account_pids(acc, self.app_cfg.global_cfg, st, procs)
                    total_apps += sum(1 for pid in app_pids if terminate_pid(pid, include_tree=True))
                    if sb["installed"] and sb["start_exe"]:
                        terminate_sandboxie_box(acc.sandbox_name or f"ClaudeIso_{acc.account_id}", sb["start_exe"])
                    st["apps"] = []
                    self.state_store.save(acc.account_id, st)
                    if stop_mihomo(acc.account_id, self.state_store, purge_config=True):
                        total_m += 1
                return f"全部停止完成：清理应用进程 {total_apps} 个，停止 Mihomo {total_m} 个"

            self._run_async(
                _job_stop_all,
                lambda msg: (self._emit_log("PASS", msg), _finish(True, msg)),
                lambda err: (self._emit_log("ERROR", err), _finish(False, err)),
            )
            return

        if action == "build_docker":
            self._emit_log("INFO", f"正在构建 Docker 镜像 ({self.app_cfg.global_cfg.docker_image})...")

            def _job_build() -> int:
                code = build_docker_image(self.app_cfg.global_cfg)
                if code != 0:
                    raise LauncherError(f"Docker 构建失败（退出码 {code}），请确认 Docker Desktop 已启动。")
                return code

            self._run_async(
                _job_build,
                lambda _: (
                    self._emit_log("PASS", f"Docker 镜像构建完成：{self.app_cfg.global_cfg.docker_image}"),
                    _finish(True, "Docker 镜像构建完成"),
                ),
                lambda err: (self._emit_log("ERROR", err), _finish(False, err)),
            )
            return

        try:
            acc = self.app_cfg.get_account(acc_id)
        except ConfigError as exc:
            self._emit_log("ERROR", str(exc))
            _finish(False, str(exc))
            return

        if action in ("mihomo_restart", "mihomo_stop"):
            self._emit_log("INFO", f"[{acc.account_id}] 正在执行 {action}...")

            def _job_m() -> str:
                if action == "mihomo_restart":
                    eff_acc = self._auto_reassign_busy_port_if_needed(acc)
                    info = start_mihomo(eff_acc, self.app_cfg.global_cfg, self.state_store, restart=True)
                    return f"Mihomo({eff_acc.account_id}) 已重启：127.0.0.1:{info['port']} (PID {info['pid']})"
                stopped = stop_mihomo(acc.account_id, self.state_store, purge_config=True)
                return f"Mihomo({acc.account_id}) " + ("已停止并清理临时配置" if stopped else "当前未运行")

            self._run_async(
                _job_m,
                lambda msg: (self._emit_log("PASS", msg), _finish(True, msg)),
                lambda err: (self._emit_log("ERROR", err), _finish(False, err)),
            )
            return

        if action == "probe_and_lock":
            self._emit_log("INFO", f"[{acc.account_id}] 正在试连住宅出口并自动锁定真实 IP、国家与地理时区...")

            def _job_probe_lock() -> dict[str, Any]:
                eff_acc = self._auto_reassign_busy_port_if_needed(acc)
                start_mihomo(eff_acc, self.app_cfg.global_cfg, self.state_store, restart=True)
                res = verify_account_egress(
                    eff_acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    force_skip_lock=True,
                    include_purity=True,
                    include_services=True,
                )
                if not res.actual_ip:
                    hop_hint = self._diagnose_hop_failure(eff_acc, res.reason)
                    self._emit_log("ERROR", f"[{eff_acc.account_id}] 底层探测详情：{res.reason}")
                    raise LauncherError(hop_hint)

                updates: dict[str, Any] = {"expected_exit_ip": res.actual_ip}
                country = res.loc or (res.purity.country if res.purity else None)
                lang_used = eff_acc.language
                if country:
                    updates["expected_country"] = country.upper()
                    lang_pair = language_for_country(country)
                    if lang_pair:
                        updates["language"] = lang_pair[0]
                        updates["locale"] = lang_pair[1]
                        lang_used = lang_pair[0]
                geo_tz = res.purity.geo_timezone if res.purity else None
                if geo_tz:
                    updates["timezone"] = geo_tz

                update_account_fields(
                    self.app_cfg.config_path,
                    self.app_cfg.secrets_path,
                    eff_acc.account_id,
                    updates,
                )
                return {
                    "ip": res.actual_ip,
                    "country": country or "-",
                    "timezone": geo_tz or eff_acc.timezone,
                    "language": lang_used,
                    "grade": res.purity.grade if res.purity else "-",
                    "score": res.purity.trust_score if res.purity else None,
                }

            def _done_probe_lock(info: dict[str, Any]) -> None:
                self._reload_config()
                sc = f" | 纯净度 [{info['grade']}] {info['score']}/100" if info["score"] is not None else ""
                msg = (
                    f"[{acc.account_id}] 已自动锁定出口 IP={info['ip']} ({info['country']}) · "
                    f"时区={info['timezone']} · 语言={info['language']}{sc}"
                )
                self._emit_log("PASS", msg)
                _finish(True, f"已自动锁定 {info['ip']} · {info['timezone']} · {info['language']}")

            self._run_async(
                _job_probe_lock,
                _done_probe_lock,
                lambda err: (self._emit_log("ERROR", f"[{acc.account_id}] 自动探测锁定失败：{err}"), _finish(False, err)),
            )
            return

        if action == "test_exit":
            mode_txt = "中转+出口双跳" if acc.use_relay else "单跳直连出口"
            self._emit_log("INFO", f"[{acc.account_id}] 正在测试出口连通性、纯净度与 Claude 访问（{mode_txt}）...")

            def _job_test_exit() -> dict[str, Any]:
                eff_acc = self._auto_reassign_busy_port_if_needed(acc)
                start_mihomo(eff_acc, self.app_cfg.global_cfg, self.state_store, restart=True)
                res = verify_account_egress(
                    eff_acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    force_skip_lock=True,
                    include_purity=True,
                    include_services=True,
                )
                if not res.actual_ip:
                    hop_hint = self._diagnose_hop_failure(eff_acc, res.reason)
                    return {
                        "account_id": eff_acc.account_id,
                        "ok": False,
                        "use_relay": eff_acc.use_relay,
                        "hop_hint": hop_hint,
                        "error": res.reason,
                    }

                svcs = res.services or {}
                claude_svc = svcs.get("claude.ai") or next(iter(svcs.values()), {})
                purity = res.purity
                country_code = (res.loc or (purity.country if purity else "") or "-").upper()
                lang_pair = language_for_country(country_code)
                return {
                    "account_id": eff_acc.account_id,
                    "ok": True,
                    "use_relay": eff_acc.use_relay,
                    "ip": res.actual_ip,
                    "country": country_code,
                    "colo": res.colo or "-",
                    "latency_ms": res.latency_ms,
                    "grade": purity.grade if purity else "-",
                    "score": purity.trust_score if purity else None,
                    "ip_type": purity.ip_type if purity else "未知",
                    "org": purity.org if purity else "",
                    "geo_timezone": purity.geo_timezone if purity else "",
                    "suggested_language": lang_pair[0] if lang_pair else "",
                    "suggested_locale": lang_pair[1] if lang_pair else "",
                    "claude_ok": bool(claude_svc.get("ok")) if isinstance(claude_svc, dict) else False,
                    "claude_ms": claude_svc.get("ms") if isinstance(claude_svc, dict) else None,
                }

            def _done_test_exit(info: dict[str, Any]) -> None:
                if info.get("ok"):
                    sc = f" | 纯净度 [{info['grade']}] {info['score']}/100 ({info['ip_type']})" if info["score"] is not None else ""
                    c_txt = f" | claude.ai {info['claude_ms']}ms" if info.get("claude_ok") else " | claude.ai 不可达"
                    msg = f"[{acc.account_id}] 出口测试通过：{info['ip']} ({info['country']}/{info['colo']}, {info['latency_ms'] or '-'}ms){sc}{c_txt}"
                    self._emit_log("PASS", msg)
                    _finish(True, f"出口测试通过：{info['ip']} ({info['country']})", detail=info)
                else:
                    friendly = info.get("hop_hint") or self._humanize_proxy_error(info.get("error") or "")
                    raw_err = info.get("error") or ""
                    self._emit_log("ERROR", f"[{acc.account_id}] 出口测试失败：{friendly}")
                    if raw_err and raw_err != friendly:
                        self._emit_log("INFO", f"[{acc.account_id}] 底层详情：{raw_err}")
                    _finish(False, friendly, detail={**info, "hop_hint": friendly})

            self._run_async(
                _job_test_exit,
                _done_test_exit,
                lambda err: (
                    self._emit_log("ERROR", f"[{acc.account_id}] 出口测试异常：{err}"),
                    _finish(False, err, detail={"account_id": acc.account_id, "ok": False, "error": err}),
                ),
            )
            return

        if action == "check_egress":
            self._emit_log("INFO", f"[{acc.account_id}] 正在开启 Mihomo 并执行五维风控体检...")

            def _job_chk() -> Any:
                eff_acc = self._auto_reassign_busy_port_if_needed(acc)
                start_mihomo(eff_acc, self.app_cfg.global_cfg, self.state_store, restart=False)
                return verify_account_egress(
                    eff_acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    include_purity=True,
                    include_services=True,
                )

            def _done_chk(res: Any) -> None:
                if res.tz_warning:
                    self._emit_log("WARN", res.tz_warning)
                p_txt = ""
                if res.purity and res.purity.trust_score is not None:
                    p_txt = f" | 纯净度 {res.purity.trust_score}/100 ({res.purity.ip_type})"
                summary = (
                    f"[{acc.account_id}] 出口IP={res.actual_ip or '-'} ({res.loc or '-'}/{res.colo or '-'}, "
                    f"{res.latency_ms or '-'}ms){p_txt} | {res.reason}"
                )
                self._emit_log("PASS" if res.ok else "BLOCK", summary)
                self._push_state()
                if res.ok:
                    toast = f"{acc.account_id} 体检通过：{res.actual_ip}"
                else:
                    friendly_reason = self._humanize_proxy_error(res.reason)
                    toast = f"{acc.account_id} 校验未通过：{friendly_reason}"
                _finish(res.ok, toast)

            self._run_async(
                _job_chk,
                _done_chk,
                lambda err: (self._emit_log("ERROR", err), _finish(False, err)),
            )
            return

        if action == "stop_account":
            self._emit_log("INFO", f"[{acc.account_id}] 正在停止该账号应用与 Mihomo...")

            def _job_stop_acc() -> str:
                stop_cdp_timezone_guard(acc.account_id)
                procs = snapshot_processes()
                st = self.state_store.load(acc.account_id)
                for app_rec in st.get("apps") or []:
                    if isinstance(app_rec, dict) and app_rec.get("cdp_guard_pid"):
                        terminate_pid(int(app_rec["cdp_guard_pid"]), include_tree=True)
                _, app_pids = discover_account_pids(acc, self.app_cfg.global_cfg, st, procs)
                killed = sum(1 for pid in app_pids if terminate_pid(pid, include_tree=True))
                sb = detect_sandboxie(self.app_cfg.global_cfg)
                if sb["installed"] and sb["start_exe"]:
                    terminate_sandboxie_box(acc.sandbox_name or f"ClaudeIso_{acc.account_id}", sb["start_exe"])
                st["apps"] = []
                self.state_store.save(acc.account_id, st)
                stopped = stop_mihomo(acc.account_id, self.state_store, purge_config=True)
                return f"已停止 {acc.account_id}：应用进程 {killed} 个，Mihomo {'已停' if stopped else '未运行'}"

            self._run_async(
                _job_stop_acc,
                lambda msg: (self._emit_log("PASS", msg), _finish(True, msg)),
                lambda err: (self._emit_log("ERROR", err), _finish(False, err)),
            )
            return

        if action == "open_egress_observatory":
            site_key = str(req.get("site") or "egress").strip().lower()
            st_cur = self.state_store.load(acc.account_id)
            chk_cur = st_cur.get("last_check") if isinstance(st_cur.get("last_check"), dict) else {}
            cur_ip = str(chk_cur.get("actual_ip") or (acc.expected_exit_ips[0] if acc.expected_exit_ips else "")).strip()
            if site_key == "ip_net_coffee":
                target_url = "https://ip.net.coffee/claude/"
                site_label = "ip.net.coffee (Claude 专项检测)"
            elif site_key == "scamalytics":
                if cur_ip and "CHANGE_ME" not in cur_ip and cur_ip != "1.2.3.4":
                    target_url = f"https://scamalytics.com/ip/{cur_ip}"
                else:
                    target_url = "https://scamalytics.com/ip"
                site_label = "Scamalytics (IP 欺诈分查询)"
            else:
                target_url = "https://blackslience-reaper.github.io/egress-observatory/"
                site_label = "Egress Observatory (综合测漏)"
            browser_kind_obs = str(req.get("browser_kind") or "").strip().lower() or None
            self._emit_log("INFO", f"[{acc.account_id}] 正在通过隔离通道拉起浏览器打开 {site_label}...")

            def _job_obs() -> dict[str, Any]:
                eff_acc = self._auto_reassign_busy_port_if_needed(acc)
                start_mihomo(eff_acc, self.app_cfg.global_cfg, self.state_store, restart=False)
                sp = build_browser_spec(
                    eff_acc,
                    self.app_cfg.global_cfg,
                    browser_kind=browser_kind_obs,
                    url_override=target_url,
                    app_mode=False,
                    other_account_ids=list(self.app_cfg.accounts.keys()),
                )
                rec = execute_launch(eff_acc, sp, self.state_store)
                return {
                    "kind": sp.kind,
                    "pid": rec.get("pid"),
                    "port": eff_acc.mihomo_port,
                    "label": site_label,
                    "url": target_url,
                }

            def _done_obs(info: dict[str, Any]) -> None:
                msg = (
                    f"[{acc.account_id}] 已在隔离 {info['kind']} (代理 :{info['port']}, PID {info['pid']}) "
                    f"中打开 {info['label']}：{info['url']}"
                )
                self._emit_log("PASS", msg)
                _finish(True, f"已在隔离浏览器打开 {info['label']}")

            self._run_async(
                _job_obs,
                _done_obs,
                lambda err: (self._emit_log("ERROR", f"[{acc.account_id}] 打开检测站失败：{err}"), _finish(False, err)),
            )
            return

        if action == "export_diagnostics":
            self._emit_log("INFO", f"[{acc.account_id}] 正在生成脱敏诊断包（自动移除所有密码与密钥）...")

            def _job_diag() -> dict[str, Any]:
                import zipfile
                from datetime import datetime as _dt

                diag_dir = self.app_cfg.global_cfg.runtime_dir / "diagnostics"
                diag_dir.mkdir(parents=True, exist_ok=True)
                stamp = _dt.now().strftime("%Y%m%d-%H%M%S")
                zip_path = diag_dir / f"claude-safe-diag-{acc.account_id}-{stamp}.zip"

                # 收集待脱敏的真实密钥字符串，确保日志中也不会意外泄漏
                sec_vals = [v for v in self._read_secrets_map_cached().values() if v and len(v) >= 4]

                def _scrub(text: str) -> str:
                    out = text
                    for sv in sec_vals:
                        out = out.replace(sv, "********")
                    return out

                # 1) 脱敏 Mihomo 配置预览
                m_cfg = build_mihomo_config(acc, self.app_cfg.global_cfg, controller_secret="<REDACTED>")
                for node in m_cfg.get("proxies", []):
                    for k in ("password", "uuid", "username", "token", "private-key", "obfs-password"):
                        if node.get(k):
                            node[k] = "********"
                mihomo_yaml = yaml.safe_dump(m_cfg, sort_keys=False, allow_unicode=True)

                # 2) Sandboxie 规则
                sb_ini = render_sandboxie_section(
                    acc,
                    self.app_cfg.global_cfg,
                    other_account_ids=list(self.app_cfg.accounts.keys()),
                )

                # 3) 脱敏汇总 JSON
                st_cur = self.state_store.load(acc.account_id)
                st_safe = {
                    "account_id": acc.account_id,
                    "mihomo_port": acc.mihomo_port,
                    "controller_port": acc.controller_port,
                    "cdp_port": acc.cdp_port,
                    "use_relay": acc.use_relay,
                    "timezone": acc.timezone,
                    "language": acc.language,
                    "expected_exit_ip": acc.expected_exit_ip_display,
                    "expected_country": acc.expected_country,
                    "strict_ip_lock": acc.strict_ip_lock,
                    "sandbox_mode": acc.sandbox_mode,
                    "sandbox_name": acc.sandbox_name,
                    "last_check": st_cur.get("last_check"),
                    "guard_stats": self.state_store.get_guard_stats(acc.account_id),
                    "kill_events": st_cur.get("kill_events") or [],
                    "apps": st_cur.get("apps") or [],
                }
                summary = {
                    "exported_at": now_iso(),
                    "version": __version__,
                    "note": "本诊断包已自动移除全部代理密码、UUID、Token 与控制器密钥。",
                    "detected": self._detect_binaries(force=False),
                    "account": st_safe,
                    "audit": _audit_to_dict(self._audits_by_id[acc.account_id])
                    if acc.account_id in self._audits_by_id
                    else None,
                }

                # 4) 日志尾部（脱敏）
                log_dir = self.app_cfg.global_cfg.runtime_dir / "logs"
                m_log_file = log_dir / f"mihomo-{acc.account_id}.log"
                ui_log_file = log_dir / "ui-console.log"
                m_log_txt = ""
                if m_log_file.is_file():
                    m_log_txt = _scrub(
                        "\n".join(m_log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-300:])
                    )
                ui_log_txt = ""
                if ui_log_file.is_file():
                    ui_log_txt = _scrub(
                        "\n".join(ui_log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-200:])
                    )

                with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("summary.json", _scrub(json.dumps(summary, ensure_ascii=False, indent=2)))
                    zf.writestr("mihomo-config-redacted.yaml", _scrub(mihomo_yaml))
                    zf.writestr("sandboxie-rules.ini", _scrub(sb_ini))
                    if m_log_txt:
                        zf.writestr(f"mihomo-{acc.account_id}.log", m_log_txt)
                    if ui_log_txt:
                        zf.writestr("ui-console.log", ui_log_txt)

                if os.name == "nt":
                    try:
                        subprocess.Popen(["explorer", f"/select,{zip_path}"])
                    except OSError:
                        pass
                return {"path": str(zip_path), "name": zip_path.name}

            def _done_diag(info: dict[str, Any]) -> None:
                msg = f"已导出脱敏诊断包：{info['name']}（不含任何密码）"
                self._emit_log("PASS", f"[{acc.account_id}] {msg} -> {info['path']}")
                _finish(True, msg, detail=info)

            self._run_async(
                _job_diag,
                _done_diag,
                lambda err: (self._emit_log("ERROR", f"[{acc.account_id}] 导出诊断包失败：{err}"), _finish(False, err)),
            )
            return

        if action == "check_update":
            self._emit_log("INFO", "正在连接 GitHub 检查最新版本...")

            def _job_check_upd() -> dict[str, Any]:
                return check_for_updates()

            def _done_check_upd(info: dict[str, Any]) -> None:
                lvl = "WARN" if info.get("has_update") else "PASS"
                self._emit_log(lvl, f"[更新] {info['message']}")
                _finish(True, info["message"], detail=info)

            self._run_async(
                _job_check_upd,
                _done_check_upd,
                lambda err: (
                    self._emit_log("ERROR", f"[更新] {err}"),
                    _finish(False, err, detail={"ok": False, "message": err}),
                ),
            )
            return

        if action == "do_update":
            self._emit_log("INFO", "正在执行一键安全更新（自动保留本地 config 与 runtime 数据）...")

            def _job_do_upd() -> dict[str, Any]:
                return perform_one_click_update()

            def _done_do_upd(res: dict[str, Any]) -> None:
                lvl = "PASS" if res.get("updated") else "INFO"
                self._emit_log(lvl, f"[更新] {res['message']}")
                _finish(True, res["message"], detail=res)

            self._run_async(
                _job_do_upd,
                _done_do_upd,
                lambda err: (
                    self._emit_log("ERROR", f"[更新] {err}"),
                    _finish(False, err, detail={"ok": False, "message": err}),
                ),
            )
            return

        if action == "restart_app":
            if self._window is not None and hasattr(self._window, "restart_application"):
                QTimer.singleShot(150, self._window.restart_application)
                _finish(True, "正在重启客户端以加载新版本…")
            else:
                _finish(False, "当前非桌面窗口模式，请手动重启。")
            return

        if action == "set_windows_tz":
            win_tz_id = str(req.get("win_tz_id") or "").strip()
            self._emit_log("INFO", f"正在请求 Windows 系统时区切换为：{win_tz_id} ...")

            def _job_set_tz() -> dict[str, Any]:
                return set_windows_timezone_elevated(win_tz_id)

            def _done_set_tz(res: dict[str, Any]) -> None:
                self._push_state()
                if res.get("ok"):
                    iana_txt = res.get("current_iana") or res.get("current_win_tz") or win_tz_id
                    msg = f"已切换为 {iana_txt}，可看桌面右下角时间确认"
                    self._emit_log("PASS", msg)
                    _finish(True, msg, detail=res)
                else:
                    msg = "系统时区尚未变更，请确认在管理员弹窗中点击了「是」。"
                    self._emit_log("WARN", msg)
                    _finish(False, msg, detail=res)

            self._run_async(
                _job_set_tz,
                _done_set_tz,
                lambda err: (self._emit_log("ERROR", f"切换系统时区失败：{err}"), _finish(False, err)),
            )
            return

        if action == "launch":
            target = str(req.get("target") or "webapp")
            backend = req.get("backend")
            browser_kind_req = str(req.get("browser_kind") or "").strip().lower() or None
            if not acc.enabled:
                msg = f"账号 {acc.account_id} 已禁用，请先在「账号与代理」页开启启用。"
                self._emit_log("WARN", msg)
                _finish(False, msg)
                return

            if target in ("desktop", "all"):
                tz_chk = is_windows_tz_matching(acc.timezone)
                if not tz_chk["ok"]:
                    cur_txt = tz_chk["current_iana"] or tz_chk["current_win_tz"] or "未知"
                    msg = (
                        f"硬性校验拦截：本机系统时区为 {cur_txt}，"
                        f"与账号目标时区 {acc.timezone} 不一致，未对齐前禁止启动 Claude Desktop。"
                    )
                    self._emit_log("BLOCK", f"[{acc.account_id}] {msg}")
                    _finish(
                        False,
                        msg,
                        detail={
                            "blocked_by": "desktop_timezone",
                            "account_id": acc.account_id,
                            "target": target,
                            **tz_chk,
                        },
                    )
                    return

            self._emit_log("INFO", f"[{acc.account_id}] 正在校验出口 IP 并启动 {target}...")

            def _job_launch() -> dict[str, Any]:
                if target in ("desktop", "all"):
                    rechk = is_windows_tz_matching(acc.timezone)
                    if not rechk["ok"]:
                        raise LauncherError(
                            f"本机系统时区 ({rechk['current_iana'] or rechk['current_win_tz']}) "
                            f"与目标时区 {acc.timezone} 不一致，拒绝启动 Claude Desktop。"
                        )
                eff_acc = self._auto_reassign_busy_port_if_needed(acc)
                start_mihomo(eff_acc, self.app_cfg.global_cfg, self.state_store, restart=False)
                chk = verify_account_egress(
                    eff_acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    include_purity=eff_acc.block_datacenter_ip,
                    include_services=False,
                )
                if not chk.ok:
                    friendly = self._humanize_proxy_error(chk.reason)
                    if chk.reason != friendly:
                        self._emit_log("INFO", f"[{eff_acc.account_id}] 启动校验底层详情：{chk.reason}")
                    raise LauncherError(f"出口校验未通过，拒绝启动：{friendly}")

                launched: list[tuple[Any, dict[str, Any]]] = []
                all_acc_ids = list(self.app_cfg.accounts.keys())
                if target == "webapp":
                    sp = build_browser_spec(
                        eff_acc,
                        self.app_cfg.global_cfg,
                        browser_kind=browser_kind_req,
                        app_mode=True,
                        other_account_ids=all_acc_ids,
                    )
                    launched.append((sp, execute_launch(eff_acc, sp, self.state_store)))
                elif target in ("chrome", "edge"):
                    sp = build_browser_spec(
                        eff_acc,
                        self.app_cfg.global_cfg,
                        browser_kind=target,
                        app_mode=False,
                        other_account_ids=all_acc_ids,
                    )
                    launched.append((sp, execute_launch(eff_acc, sp, self.state_store)))
                elif target == "desktop":
                    sp = build_claude_desktop_spec(
                        eff_acc,
                        self.app_cfg.global_cfg,
                        other_account_ids=all_acc_ids,
                    )
                    launched.append((sp, execute_launch(eff_acc, sp, self.state_store)))
                elif target == "all":
                    sp1 = build_browser_spec(
                        eff_acc,
                        self.app_cfg.global_cfg,
                        app_mode=True,
                        other_account_ids=all_acc_ids,
                    )
                    launched.append((sp1, execute_launch(eff_acc, sp1, self.state_store)))
                    sp2 = build_claude_desktop_spec(
                        eff_acc,
                        self.app_cfg.global_cfg,
                        other_account_ids=all_acc_ids,
                    )
                    launched.append((sp2, execute_launch(eff_acc, sp2, self.state_store)))
                elif target == "code":
                    chosen = str(backend or eff_acc.claude_code.get("backend", "native"))
                    if chosen == "native":
                        sp = build_claude_code_native_spec(
                            eff_acc,
                            self.app_cfg.global_cfg,
                            other_account_ids=all_acc_ids,
                        )
                    elif chosen == "docker":
                        sp = build_claude_code_docker_spec(eff_acc, self.app_cfg.global_cfg)
                    else:
                        sp = build_claude_code_wsl_spec(eff_acc, self.app_cfg.global_cfg)
                    is_sb_start = bool(
                        sp.sandbox_active
                        and sp.sandbox_name
                        and sp.command
                        and Path(sp.command[0]).name.lower() == "start.exe"
                    )
                    before_box_pids: set[int] = (
                        set(list_sandboxie_box_pids(sp.sandbox_name, sp.command[0]) or ())  # type: ignore[arg-type]
                        if is_sb_start
                        else set()
                    )
                    creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
                    cmd = ["cmd.exe", "/k", *sp.command] if os.name == "nt" else sp.command
                    proc = subprocess.Popen(
                        cmd,
                        env=sp.env,
                        cwd=str(sp.cwd) if sp.cwd else None,
                        creationflags=creationflags,
                    )
                    sandbox_verified = False
                    sandbox_pids: list[int] = []
                    if is_sb_start and sp.sandbox_name:
                        containment = verify_box_process_containment(
                            sp.sandbox_name,
                            sp.command[0],
                            timeout_sec=5.0,
                            expected_exe_names=("cmd.exe", "node.exe", "claude.exe", "powershell.exe"),
                            before_pids=before_box_pids,
                        )
                        if not containment["verified"]:
                            terminate_pid(proc.pid, include_tree=True)
                            if not before_box_pids:
                                terminate_sandboxie_box(sp.sandbox_name, sp.command[0])
                            raise LauncherError(
                                f"Claude Code 启动后沙盒入笼核验失败：{containment['detail']}，已中止启动防裸奔。"
                            )
                        sandbox_verified = True
                        matched_pids = list(containment.get("matched_pids") or [])
                        sandbox_pids = matched_pids or list(containment["pids"])
                    rec = {
                        "kind": sp.kind,
                        "pid": proc.pid,
                        "launcher_pid": proc.pid,
                        "profile_dir": str(sp.profile_dir) if sp.profile_dir else None,
                        "container_name": sp.container_name,
                        "wsl_distro": sp.wsl_distro,
                        "sandbox_active": sp.sandbox_active,
                        "sandbox_name": sp.sandbox_name,
                        "sandbox_verified": sandbox_verified,
                        "sandbox_pids": sandbox_pids,
                        "cdp_port": sp.cdp_port,
                        "started_at": now_iso(),
                    }
                    self.state_store.add_app(eff_acc.account_id, rec)
                    launched.append((sp, rec))
                else:
                    raise LauncherError(f"未知启动目标：{target}")
                return {"check": chk, "launched": launched}

            def _done_launch(payload: dict[str, Any]) -> None:
                chk = payload["check"]
                if chk.tz_warning:
                    self._emit_log("WARN", chk.tz_warning)
                names = []
                for sp, rec in payload["launched"]:
                    names.append(sp.kind)
                    sb_tag = (
                        f" · 沙盒实测入笼 ({len(rec.get('sandbox_pids') or [])} 进程)"
                        if rec.get("sandbox_verified")
                        else ""
                    )
                    self._emit_log(
                        "PASS",
                        f"[{acc.account_id}] IP 锁死通过 ({chk.actual_ip}, {chk.loc}/{chk.colo})，已启动 {sp.kind} (PID {rec.get('pid')}){sb_tag}",
                    )
                _finish(True, f"已启动 {', '.join(names)}（出口 {chk.actual_ip}）")

            self._run_async(
                _job_launch,
                _done_launch,
                lambda err: (self._emit_log("BLOCK", f"[{acc.account_id}] {err}"), _finish(False, err)),
            )

    @Slot(str, result=str)
    def saveAccount(self, payload_json: str) -> str:  # noqa: N802
        try:
            data = json.loads(payload_json)
            save_account_profile(
                config_path=self.app_cfg.config_path,
                secrets_path=self.app_cfg.secrets_path,
                account_id=data["account_id"],
                profile=data["profile"],
                secrets_values=data["secrets"],
            )
            self._reload_config()
            self._emit_log("PASS", f"已保存账号 {data['account_id']}（非敏感配置与 secrets.env 已分离落盘）")
            return json.dumps({"ok": True}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            self._emit_log("ERROR", f"保存失败：{exc}")
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def createAccount(self, account_id: str) -> str:  # noqa: N802
        try:
            acc_id = account_id.strip()
            if acc_id in self.app_cfg.accounts:
                raise ConfigError(f"账号 {acc_id} 已存在。")
            used_ports = {a.mihomo_port for a in self.app_cfg.accounts.values()} | {
                a.controller_port for a in self.app_cfg.accounts.values()
            }
            port = 17891
            while port in used_ports or (port + 10000) in used_ports:
                port += 1

            profile = {
                "display_name": f"{acc_id} 隔离账号",
                "enabled": True,
                "mihomo_port": port,
                "controller_port": port + 10000,
                "expected_exit_ip": "203.0.113.100",
                "expected_country": "US",
                "strict_ip_lock": True,
                "block_datacenter_ip": False,
                "timezone": "America/Los_Angeles",
                "language": "en-US",
                "locale": "en_US.UTF-8",
                "allow_wsl_lan": False,
                "ipv6": False,
                "use_relay": False,
                "relay_type": "http",
                "relay_port": 7897,
                "relay_udp": True,
                "exit_type": "socks5",
                "exit_port": 1080,
                "exit_udp": True,
                "exit_tls": False,
                "browser_default": "chrome",
                "browser_start_url": "https://claude.ai",
                "isolate_appdata": True,
                "code_backend": "native",
                "workspace_dir": f"[TARGET_PATH]/workspace-{acc_id}",
                "wsl_distro": f"claude-{acc_id}",
                "wsl_network_mode": "auto",
            }
            acc_env = account_env_prefix(acc_id)
            secrets_values = {
                "relay_server": "127.0.0.1",
                "relay_password": "",
                "exit_server": "198.51.100.100",
                "exit_user": f"CHANGE_ME_{acc_env}_EXIT_USER",
                "exit_pass": f"CHANGE_ME_{acc_env}_EXIT_PASS",
            }
            save_account_profile(
                self.app_cfg.config_path,
                self.app_cfg.secrets_path,
                acc_id,
                profile,
                secrets_values,
            )
            self._reload_config()
            self._emit_log("PASS", f"已新建账号 {acc_id}（独立端口 :{port}），请填入静态住宅代理与锁死 IP。")
            return json.dumps({"ok": True}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def deleteAccount(self, account_id_or_json: str) -> str:  # noqa: N802
        try:
            raw = (account_id_or_json or "").strip()
            purge_data = False
            if raw.startswith("{"):
                parsed = json.loads(raw)
                account_id = str(parsed.get("account_id") or "").strip()
                purge_data = bool(parsed.get("purge_data", False))
            else:
                account_id = raw

            if len(self.app_cfg.accounts) <= 1:
                raise ConfigError("至少需要保留 1 个账号配置。")
            acc = self.app_cfg.get_account(account_id)

            if purge_data:
                purge_account_local_data(acc, self.app_cfg.global_cfg, self.state_store)
            delete_account_profile(
                self.app_cfg.config_path,
                self.app_cfg.secrets_path,
                account_id,
                remove_secrets=purge_data,
            )
            self._reload_config()
            suffix = "（已彻底清理本地数据、沙盒残留与密钥）" if purge_data else "（保留历史本地数据目录）"
            self._emit_log("WARN", f"已移除账号：{account_id}{suffix}")
            return json.dumps({"ok": True, "purged": purge_data}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def saveGlobalSettings(self, payload_json: str) -> str:  # noqa: N802
        try:
            updates = json.loads(payload_json)
            save_global_settings(self.app_cfg.config_path, self.app_cfg.secrets_path, updates)
            self._reload_config()
            self._emit_log("PASS", "已保存全局路径与防封策略。")
            return json.dumps({"ok": True}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def pickFile(self, title: str) -> str:  # noqa: N802
        path, _ = QFileDialog.getOpenFileName(
            self._window, title, str(PROJECT_ROOT), "可执行文件 (*.exe);;所有文件 (*.*)"
        )
        return path or ""

    @Slot(str, result=str)
    def pickDirectory(self, title: str) -> str:  # noqa: N802
        return QFileDialog.getExistingDirectory(self._window, title, str(PROJECT_ROOT)) or ""

    @Slot()
    def openConfigDir(self) -> None:  # noqa: N802
        if os.name == "nt":
            os.startfile(str(self.app_cfg.config_path.parent))  # type: ignore[attr-defined]

    @Slot(result=str)
    def openWindowsTimezoneSettings(self) -> str:  # noqa: N802
        try:
            open_windows_timezone_settings()
            return json.dumps({"ok": True}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def checkDesktopTimezone(self, account_id: str) -> str:  # noqa: N802
        try:
            acc = self.app_cfg.get_account(account_id)
            chk = is_windows_tz_matching(acc.timezone)
            self._adjust_monitor_interval()
            self._push_state()
            return json.dumps({"account_id": acc.account_id, **chk}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def previewDryRun(self, account_id: str) -> str:  # noqa: N802
        acc = self.app_cfg.get_account(account_id)
        specs = [
            build_browser_spec(acc, self.app_cfg.global_cfg, app_mode=True, dry_run=True),
            build_browser_spec(acc, self.app_cfg.global_cfg, browser_kind="chrome", dry_run=True),
            build_browser_spec(acc, self.app_cfg.global_cfg, browser_kind="edge", dry_run=True),
            build_claude_desktop_spec(acc, self.app_cfg.global_cfg, dry_run=True),
            build_claude_code_native_spec(acc, self.app_cfg.global_cfg, dry_run=True),
            build_claude_code_docker_spec(acc, self.app_cfg.global_cfg, dry_run=True),
            build_claude_code_wsl_spec(acc, self.app_cfg.global_cfg, dry_run=True),
        ]
        blocks = [
            f"# 账号 {acc.account_id} 各端隔离启动命令（代理 127.0.0.1:{acc.mihomo_port}，锁死 IP {acc.expected_exit_ip_display}）\n"
        ]
        for sp in specs:
            blocks.append(f"=== {sp.kind} ===")
            blocks.append(" ".join(sp.command))
            if sp.profile_dir:
                blocks.append(f"profile_dir: {sp.profile_dir}")
            for note in sp.notes:
                blocks.append(f"[NOTE] {note}")
            blocks.append("")
        return "\n".join(blocks)

    @Slot(str, result=str)
    def parseProxyString(self, raw: str) -> str:  # noqa: N802
        try:
            parsed = parse_proxy_string(raw)
            return json.dumps({"ok": True, "parsed": parsed}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, str, result=str)
    def alignAccountTimezone(self, account_id: str, timezone_str: str) -> str:  # noqa: N802
        try:
            tz = timezone_str.strip()
            if not tz:
                raise ConfigError("目标时区不能为空。")
            update_account_fields(
                self.app_cfg.config_path,
                self.app_cfg.secrets_path,
                account_id,
                {"timezone": tz},
            )
            self._reload_config()
            self._emit_log("PASS", f"[{account_id}] 已一键对齐绑定时区为 {tz}")
            return json.dumps({"ok": True, "timezone": tz}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(result=str)
    def listClashVergeNodes(self) -> str:  # noqa: N802
        try:
            res = discover_clash_verge_profiles()
            return json.dumps({"ok": True, **res}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def importClashNode(self, payload_json: str) -> str:  # noqa: N802
        try:
            req = json.loads(payload_json)
            res = import_clash_node_to_account(
                config_path=self.app_cfg.config_path,
                secrets_path=self.app_cfg.secrets_path,
                account_id=str(req["account_id"]),
                profile_file=str(req["profile_file"]),
                node_index=int(req["index"]),
                role=str(req.get("role") or "relay"),
            )
            self._reload_config()
            self._emit_log(
                "PASS",
                f"[{res['account_id']}] 已从 Clash Verge 脱敏导入「{res['node_name']}」-> {res['role']}（密钥存 secrets.env）",
            )
            return json.dumps({"ok": True, **res}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            self._emit_log("ERROR", f"导入节点失败：{exc}")
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, int, result=str)
    def removeRelayFallback(self, account_id: str, index: int) -> str:  # noqa: N802
        try:
            remove_relay_fallback(
                config_path=self.app_cfg.config_path,
                secrets_path=self.app_cfg.secrets_path,
                account_id=account_id,
                index=int(index),
            )
            self._reload_config()
            self._emit_log("WARN", f"[{account_id}] 已移除备用中转 #{index + 1}")
            return json.dumps({"ok": True}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def previewSandboxieIni(self, account_id: str) -> str:  # noqa: N802
        acc = self.app_cfg.get_account(account_id)
        ws_raw = str(acc.claude_code.get("workspace_dir") or "").strip()
        ws = Path(ws_raw) if ws_raw and "[TARGET_PATH]" not in ws_raw else None
        return render_sandboxie_section(
            acc,
            self.app_cfg.global_cfg,
            workspace_dir=ws,
            other_account_ids=list(self.app_cfg.accounts.keys()),
        )

    @Slot(str, result=str)
    def applySandboxieBox(self, account_id: str) -> str:  # noqa: N802
        try:
            acc = self.app_cfg.get_account(account_id)
            ws_raw = str(acc.claude_code.get("workspace_dir") or "").strip()
            ws = Path(ws_raw) if ws_raw and "[TARGET_PATH]" not in ws_raw else None
            res = ensure_sandboxie_box(
                acc,
                self.app_cfg.global_cfg,
                workspace_dir=ws,
                apply_live=True,
                other_account_ids=list(self.app_cfg.accounts.keys()),
            )
            self._emit_log("PASS" if res["applied"] else "WARN", f"[{account_id}] {res['detail']}")
            return json.dumps({"ok": bool(res["applied"] or res["snippet_path"]), **res}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def resetAccountProfile(self, account_id: str) -> str:  # noqa: N802
        try:
            acc = self.app_cfg.get_account(account_id)
            res = archive_and_reset_account_profile(acc, self.app_cfg.global_cfg, self.state_store)
            self._archives_cache = None
            self._adjust_monitor_interval()
            self._push_state(force=True)
            self._emit_log(
                "WARN",
                f"[{account_id}] 已完成一键洗白换机：归档 {res['files_archived']} 个文件，重建干净环境",
            )
            return json.dumps({"ok": True, **res}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            self._emit_log("ERROR", f"洗白重置失败：{exc}")
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, str, result=str)
    def restoreAccountArchive(self, account_id: str, archive_name: str) -> str:  # noqa: N802
        try:
            acc = self.app_cfg.get_account(account_id)
            res = restore_profile_archive(acc, self.app_cfg.global_cfg, self.state_store, archive_name)
            self._archives_cache = None
            self._adjust_monitor_interval()
            self._push_state(force=True)
            self._emit_log("PASS", f"[{account_id}] 已从归档 {archive_name} 恢复 {res['restored_files']} 个文件")
            return json.dumps({"ok": True, **res}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(result=str)
    def openSandboxieInstaller(self) -> str:  # noqa: N802
        sb = detect_sandboxie(self.app_cfg.global_cfg)
        installer = sb.get("installer_path") or ""
        if not installer or not Path(installer).is_file():
            return json.dumps({"ok": False, "error": "未找到 Sandboxie-Plus 安装包。"}, ensure_ascii=False)
        if os.name == "nt":
            os.startfile(installer)  # type: ignore[attr-defined]
        return json.dumps({"ok": True, "path": installer}, ensure_ascii=False)

    @Slot(str, result=str)
    def previewMihomoYaml(self, account_id: str) -> str:  # noqa: N802
        acc = self.app_cfg.get_account(account_id)
        cfg = build_mihomo_config(acc, self.app_cfg.global_cfg, controller_secret="<GENERATED_AT_RUNTIME>")
        for node in cfg.get("proxies", []):
            for key in ("password", "uuid", "username", "token", "private-key", "obfs-password"):
                if node.get(key):
                    node[key] = "******** (来自 config/secrets.env)"
        return yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True)

    def shutdown(self) -> None:
        if self._is_shutdown:
            return
        self._is_shutdown = True
        self.monitor_timer.stop()
        self.watchdog_timer.stop()
        for acc_id in list(self.app_cfg.accounts.keys()):
            stop_cdp_timezone_guard(acc_id)
        for worker in list(self._workers):
            worker.cancel()
            if worker.isRunning():
                worker.wait(400)


class _DesktopWebPage(QWebEnginePage):
    """记录前端控制台错误到本地日志，方便排查且保持原生体验。"""

    def __init__(
        self,
        profile: QWebEngineProfile,
        log_file: Path,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(profile, parent)
        self._log_file = log_file

    def javaScriptConsoleMessage(  # noqa: N802
        self,
        level: QWebEnginePage.JavaScriptConsoleMessageLevel,
        message: str,
        line_number: int,
        source_id: str,
    ) -> None:
        if level == QWebEnginePage.JavaScriptConsoleMessageLevel.ErrorMessageLevel:
            try:
                self._log_file.parent.mkdir(parents=True, exist_ok=True)
                with self._log_file.open("a", encoding="utf-8") as fp:
                    fp.write(f"[{now_iso()}] JS_ERR {source_id}:{line_number} {message}\n")
            except OSError:
                pass


class ClaudeIsoMainWindow(QMainWindow):
    """原生 Windows 窗口容器，承载纯本地现代 Web 桌面界面。"""

    def __init__(
        self,
        config_path: Path | None = None,
        secrets_path: Path | None = None,
        auto_monitor: bool = True,
    ) -> None:
        super().__init__()
        self.setWindowTitle(f"Claude Safe — 多账号安全隔离客户端 v{__version__}")
        self.setWindowIcon(create_app_icon())
        self.resize(1240, 800)
        self.setMinimumSize(1020, 680)
        self.setStyleSheet("QMainWindow { background-color: #141413; }")

        self.bridge = DesktopBridge(
            parent_window=self,
            config_path=config_path,
            secrets_path=secrets_path,
            auto_monitor=auto_monitor,
        )

        # 原生 Qt 首屏占位页：窗口 0ms 即响应可拖动，WebEngine 首帧就绪后瞬切
        # 先创建 _stack 再创建 _web_profile，保证 Qt 析构时先销毁 page/view 再释放 profile
        self._stack = QStackedWidget(self)
        splash = QWidget(self._stack)
        splash.setStyleSheet("background-color: #141413;")
        sp_layout = QVBoxLayout(splash)
        sp_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_title = QLabel(f"Claude Safe v{__version__}", splash)
        lbl_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_title.setStyleSheet("color: #f4f3ee; font-size: 20px; font-weight: 700;")
        lbl_sub = QLabel("正在初始化本地安全隔离工作台…", splash)
        lbl_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_sub.setStyleSheet("color: #a8a49c; font-size: 13px; margin-top: 6px;")
        sp_layout.addWidget(lbl_title)
        sp_layout.addWidget(lbl_sub)

        # 内存级无痕 WebEngine Profile + 限制 4MB 内存缓存上限，避免长驻膨胀
        self._web_profile = QWebEngineProfile(self)
        self._web_profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
        self._web_profile.setHttpCacheMaximumSize(4 * 1024 * 1024)
        self._web_profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies
        )

        self.web = QWebEngineView(self._stack)
        self._web_page = _DesktopWebPage(
            self._web_profile,
            self.bridge.app_cfg.global_cfg.runtime_dir / "logs" / "ui-console.log",
            self.web,
        )
        self._web_page.setBackgroundColor(QColor("#141413"))
        self.web.setPage(self._web_page)
        self.web.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)

        self.channel = QWebChannel(self._web_page)
        self.channel.registerObject("bridge", self.bridge)
        self._web_page.setWebChannel(self.channel)

        self._stack.addWidget(splash)
        self._stack.addWidget(self.web)
        self._stack.setCurrentWidget(splash)
        self.setCentralWidget(self._stack)

        self.web.loadFinished.connect(lambda _ok: self._stack.setCurrentWidget(self.web))
        QTimer.singleShot(2500, lambda: self._stack.setCurrentWidget(self.web))

        index_html = (UI_DIR / "index.html").resolve()
        self.web.setUrl(QUrl.fromLocalFile(str(index_html)))

        self._really_quit = False
        self._tray_notified = False
        self._tray: QSystemTrayIcon | None = None
        self._single_instance_server: QLocalServer | None = None
        self._init_tray()
        self.bridge.configChanged.connect(self._rebuild_tray_menu)

    def _init_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray = QSystemTrayIcon(create_app_icon(), self)
        tray.setToolTip(f"Claude Safe v{__version__} — 多账号安全隔离守护中")
        tray.activated.connect(self._on_tray_activated)
        self._tray = tray
        self._rebuild_tray_menu()
        tray.show()

    def _rebuild_tray_menu(self) -> None:
        if self._tray is None:
            return
        menu = QMenu(self)
        act_show = QAction("显示主窗口", menu)
        act_show.triggered.connect(lambda: _force_show_window(self))
        menu.addAction(act_show)

        launch_menu = menu.addMenu("快捷启动独立窗")
        for acc in self.bridge.app_cfg.accounts.values():
            if not acc.enabled:
                continue
            act = QAction(f"{acc.account_id} · {acc.display_name}", launch_menu)
            acc_id = acc.account_id
            act.triggered.connect(
                lambda _checked=False, aid=acc_id: self.bridge.runAction(
                    json.dumps({"action": "launch", "account_id": aid, "target": "webapp"})
                )
            )
            launch_menu.addAction(act)

        menu.addSeparator()
        act_audit = QAction("立即执行防漏巡检", menu)
        act_audit.triggered.connect(lambda: self.bridge.triggerAudit(False, False))
        menu.addAction(act_audit)

        act_stop = QAction("停止全部隔离环境", menu)
        act_stop.triggered.connect(
            lambda: self.bridge.runAction(json.dumps({"action": "stop_all"}))
        )
        menu.addAction(act_stop)

        menu.addSeparator()
        act_quit = QAction("彻底退出客户端", menu)
        act_quit.triggered.connect(self.quit_completely)
        menu.addAction(act_quit)

        self._tray.setContextMenu(menu)

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            _force_show_window(self)

    def quit_completely(self) -> None:
        self._really_quit = True
        if self._single_instance_server is not None:
            try:
                self._single_instance_server.close()
            except Exception:
                pass
            self._single_instance_server = None
        if self._tray is not None:
            self._tray.hide()
        self.bridge.shutdown()
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def restart_application(self) -> None:
        """释放单实例管道并拉起全新客户端进程，用于一键更新后无缝重启。"""
        if self._single_instance_server is not None:
            try:
                self._single_instance_server.close()
            except Exception:
                pass
            self._single_instance_server = None
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                subprocess, "DETACHED_PROCESS", 0
            )
        if getattr(sys, "frozen", False):
            # 便携版冻结可执行文件：直接重新拉起自身 exe
            subprocess.Popen(
                [sys.executable],
                cwd=str(Path(sys.executable).resolve().parent),
                creationflags=creationflags,
            )
        else:
            entry = PROJECT_ROOT / "claude-iso-gui.py"
            if entry.is_file():
                subprocess.Popen(
                    [sys.executable, str(entry)],
                    cwd=str(PROJECT_ROOT),
                    creationflags=creationflags,
                )
        self.quit_completely()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if (
            not self._really_quit
            and self._tray is not None
            and self.bridge.app_cfg.global_cfg.minimize_to_tray
        ):
            event.ignore()
            self.hide()
            self._web_profile.clearHttpCache()
            self.bridge.set_window_hidden(True)
            if not self._tray_notified:
                self._tray_notified = True
                self._tray.showMessage(
                    "Claude Safe 已最小化到托盘",
                    "CDP 原生时区守护、自动防漏审计与 30s IP 漂移看门狗仍在后台低耗运行，右键托盘可随时彻底退出。",
                    QSystemTrayIcon.MessageIcon.Information,
                    3200,
                )
            return
        if self._tray is not None:
            self._tray.hide()
        self.bridge.shutdown()
        super().closeEvent(event)


def _force_show_window(win: QMainWindow) -> None:
    """确保从无窗脚本/后台终端拉起时也能强制正常显示并置前。"""
    win.showNormal()
    win.raise_()
    win.activateWindow()
    if isinstance(win, ClaudeIsoMainWindow):
        win.bridge.set_window_hidden(False)
    if os.name == "nt":
        try:
            import ctypes

            hwnd = int(win.winId())
            user32 = ctypes.windll.user32
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE
            user32.SetForegroundWindow(hwnd)
        except Exception:
            pass


SINGLE_INSTANCE_PIPE = "ClaudeSafeIsoGui_SingleInstance_v1"


def _try_activate_existing_instance() -> bool:
    """若已有客户端实例在运行（含托盘常驻），通过本地命名管道秒级唤醒其窗口。"""
    sock = QLocalSocket()
    sock.connectToServer(SINGLE_INSTANCE_PIPE)
    if not sock.waitForConnected(220):
        return False
    sock.write(b"SHOW\n")
    sock.flush()
    sock.waitForBytesWritten(300)
    sock.disconnectFromServer()
    return True


def _start_single_instance_server(win: ClaudeIsoMainWindow) -> QLocalServer | None:
    """启动本地命名管道监听，再次双击桌面图标时唤醒当前窗口而非重复多开。"""
    QLocalServer.removeServer(SINGLE_INSTANCE_PIPE)
    server = QLocalServer(win)
    if not server.listen(SINGLE_INSTANCE_PIPE):
        return None

    def _on_conn() -> None:
        while server.hasPendingConnections():
            conn = server.nextPendingConnection()
            if conn is not None:
                conn.waitForReadyRead(100)
                conn.readAll()
                conn.disconnectFromServer()
                conn.deleteLater()
        _force_show_window(win)

    server.newConnection.connect(_on_conn)
    return server


def launch_gui(
    config_path: Path | None = None,
    secrets_path: Path | None = None,
) -> int:
    """启动现代桌面客户端主事件循环（单实例互斥：重复点击图标秒级唤醒托盘窗口）。"""
    app = QApplication.instance() or QApplication(sys.argv)
    if _try_activate_existing_instance():
        return 0
    win = ClaudeIsoMainWindow(config_path=config_path, secrets_path=secrets_path)
    win._single_instance_server = _start_single_instance_server(win)
    _force_show_window(win)
    QTimer.singleShot(180, lambda: _force_show_window(win))
    return int(app.exec())
