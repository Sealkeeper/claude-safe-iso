"""Windows 本地多账号 Claude 隔离启动器 — PySide6 QtWebEngine + QWebChannel 现代桌面客户端。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

import yaml
from PySide6.QtCore import QObject, Qt, QThread, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMenu, QSystemTrayIcon

from . import __version__
from .cdp_guard import get_cdp_guard_status, stop_cdp_timezone_guard
from .clash_import import (
    discover_clash_verge_profiles,
    import_clash_node_to_account,
    mask_server_hint,
    remove_relay_fallback,
)
from .config import ACCENT_COLOR_PALETTE, AccountConfig, AppConfig, ConfigError, init_config_files, load_config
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
    restore_profile_archive,
)
from .sandboxie import (
    detect_sandboxie,
    ensure_sandboxie_box,
    render_sandboxie_section,
    terminate_sandboxie_box,
)
from .utils import PROJECT_ROOT, LauncherError, StateStore, detect_local_system_proxy, now_iso, terminate_pid
from .verifier import check_timezone_status, check_windows_timezone_notice, verify_account_egress

UI_DIR = Path(__file__).resolve().parent / "ui"


def create_app_icon() -> QIcon:
    """加载或动态绘制客户端高分图标。"""
    ico_file = PROJECT_ROOT / "assets" / "claude-iso.ico"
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


class TaskWorker(QThread):
    """通用后台线程，避免代理启动、IP 体检与 Netstat 巡检阻塞界面。"""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._fn = fn

    def run(self) -> None:
        try:
            result = self._fn()
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))
            return
        self.succeeded.emit(result)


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
        self._audits_by_id: dict[str, AccountAudit] = {}
        self._audited_at: str = "-"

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
        self.watchdog_timer.setInterval(max(10, self.app_cfg.global_cfg.ip_watchdog_interval_sec) * 1000)
        self.watchdog_timer.timeout.connect(self._run_ip_watchdog_tick)

        if auto_monitor:
            self.monitor_timer.start()
            self.watchdog_timer.start()
            QTimer.singleShot(350, lambda: self.triggerAudit(False, True))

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

    def _detect_binaries(self) -> dict[str, dict[str, Any]]:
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
        }
        cv = discover_clash_verge_profiles()
        out["clash_verge"] = {
            "ok": bool(cv.get("found")),
            "profiles_count": len(cv.get("profiles") or []),
            "nodes_count": len(cv.get("nodes") or []),
        }
        out["local_proxy"] = detect_local_system_proxy()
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

    def build_state_dict(self) -> dict[str, Any]:
        g = self.app_cfg.global_cfg
        accounts_list: list[dict[str, Any]] = []
        for acc in self.app_cfg.accounts.values():
            st = self.state_store.load(acc.account_id)
            chk = st.get("last_check")
            geo_tz = ((chk or {}).get("purity") or {}).get("geo_timezone") if isinstance(chk, dict) else None
            secrets_ready, missing_labels, first_missing_input = self._summarize_missing_secrets(acc)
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
                    "relay_strategy": acc.relay_strategy,
                    "relay": {
                        k: v
                        for k, v in acc.relay.items()
                        if k not in ("password", "uuid", "username", "token", "private-key", "obfs-password")
                    },
                    "relay_fallbacks": fallbacks_view,
                    "exit": {k: v for k, v in acc.exit_proxy.items() if k not in ("password", "username")},
                    "browser": acc.browser,
                    "claude_desktop": acc.claude_desktop,
                    "claude_code": acc.claude_code,
                    "secrets": read_account_secret_values(acc.account_id, self.app_cfg.secrets_path),
                    "last_check": chk,
                    "kill_events": st.get("kill_events") or [],
                    "archives": list_profile_archives(acc.account_id, g),
                    "tz_status": check_timezone_status(
                        acc.timezone,
                        geo_timezone=geo_tz,
                        cdp_override_enabled=acc.cdp_timezone_override,
                    ),
                    "tz_warning": check_windows_timezone_notice(
                        acc.timezone,
                        geo_timezone=geo_tz,
                        cdp_override_enabled=acc.cdp_timezone_override,
                    ),
                }
            )

        return {
            "version": __version__,
            "palette": list(ACCENT_COLOR_PALETTE),
            "config_path": str(self.app_cfg.config_path),
            "secrets_path": str(self.app_cfg.secrets_path),
            "warnings": self.app_cfg.warnings,
            "audited_at": self._audited_at,
            "detected": self._detect_binaries(),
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

    def _push_state(self) -> None:
        self.stateUpdated.emit(json.dumps(self.build_state_dict(), ensure_ascii=False))

    def _reload_config(self) -> None:
        self.app_cfg = load_config(
            config_path=self._config_path_override,
            secrets_path=self._secrets_path_override,
        )
        self.state_store = StateStore(self.app_cfg.global_cfg.runtime_dir)
        self.watchdog_timer.setInterval(max(10, self.app_cfg.global_cfg.ip_watchdog_interval_sec) * 1000)
        self._push_state()

    def _run_ip_watchdog_tick(self) -> None:
        """后台 IP 漂移看门狗：仅复核运行中的通道，一旦漂移立即触发 Kill Switch。"""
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

    @Slot(str)
    def runAction(self, payload_json: str) -> None:  # noqa: N802
        req = json.loads(payload_json)
        action = str(req.get("action") or "")
        acc_id = str(req.get("account_id") or "")

        def _finish(ok: bool, toast: str) -> None:
            self.actionFinished.emit(json.dumps({"ok": ok, "toast": toast}, ensure_ascii=False))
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
                    info = start_mihomo(acc, self.app_cfg.global_cfg, self.state_store, restart=True)
                    return f"Mihomo({acc.account_id}) 已重启：127.0.0.1:{info['port']} (PID {info['pid']})"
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
                start_mihomo(acc, self.app_cfg.global_cfg, self.state_store, restart=True)
                res = verify_account_egress(
                    acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    force_skip_lock=True,
                    include_purity=True,
                    include_services=True,
                )
                if not res.actual_ip:
                    raise LauncherError(f"试连失败，未能获取真实出口 IP：{res.reason}")

                updates: dict[str, Any] = {"expected_exit_ip": res.actual_ip}
                country = res.loc or (res.purity.country if res.purity else None)
                if country:
                    updates["expected_country"] = country.upper()
                geo_tz = res.purity.geo_timezone if res.purity else None
                if geo_tz:
                    updates["timezone"] = geo_tz

                update_account_fields(
                    self.app_cfg.config_path,
                    self.app_cfg.secrets_path,
                    acc.account_id,
                    updates,
                )
                return {
                    "ip": res.actual_ip,
                    "country": country or "-",
                    "timezone": geo_tz or acc.timezone,
                    "grade": res.purity.grade if res.purity else "-",
                    "score": res.purity.trust_score if res.purity else None,
                }

            def _done_probe_lock(info: dict[str, Any]) -> None:
                self._reload_config()
                sc = f" | 纯净度 [{info['grade']}] {info['score']}/100" if info["score"] is not None else ""
                msg = f"[{acc.account_id}] 已自动锁定出口 IP={info['ip']} ({info['country']}) · 时区={info['timezone']}{sc}"
                self._emit_log("PASS", msg)
                _finish(True, f"已自动锁定 {info['ip']} · {info['timezone']}")

            self._run_async(
                _job_probe_lock,
                _done_probe_lock,
                lambda err: (self._emit_log("ERROR", f"[{acc.account_id}] 自动探测锁定失败：{err}"), _finish(False, err)),
            )
            return

        if action == "check_egress":
            self._emit_log("INFO", f"[{acc.account_id}] 正在开启 Mihomo 并执行五维风控体检...")

            def _job_chk() -> Any:
                start_mihomo(acc, self.app_cfg.global_cfg, self.state_store, restart=False)
                return verify_account_egress(
                    acc,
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
                toast = f"{acc.account_id} 体检通过：{res.actual_ip}" if res.ok else f"{acc.account_id} 已拦截：{res.reason}"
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

        if action == "launch":
            target = str(req.get("target") or "webapp")
            backend = req.get("backend")
            if not acc.enabled:
                msg = f"账号 {acc.account_id} 已禁用，请先在「账号与代理」页开启启用。"
                self._emit_log("WARN", msg)
                _finish(False, msg)
                return

            self._emit_log("INFO", f"[{acc.account_id}] 正在校验出口 IP 并启动 {target}...")

            def _job_launch() -> dict[str, Any]:
                start_mihomo(acc, self.app_cfg.global_cfg, self.state_store, restart=False)
                chk = verify_account_egress(
                    acc,
                    self.app_cfg.global_cfg,
                    state_store=self.state_store,
                    include_purity=acc.block_datacenter_ip,
                    include_services=False,
                )
                if not chk.ok:
                    raise LauncherError(f"出口 IP 校验未通过，拒绝启动：{chk.reason}")

                launched: list[tuple[Any, dict[str, Any]]] = []
                if target == "webapp":
                    sp = build_browser_spec(acc, self.app_cfg.global_cfg, app_mode=True)
                    launched.append((sp, execute_launch(acc, sp, self.state_store)))
                elif target in ("chrome", "edge"):
                    sp = build_browser_spec(acc, self.app_cfg.global_cfg, browser_kind=target, app_mode=False)
                    launched.append((sp, execute_launch(acc, sp, self.state_store)))
                elif target == "desktop":
                    sp = build_claude_desktop_spec(acc, self.app_cfg.global_cfg)
                    launched.append((sp, execute_launch(acc, sp, self.state_store)))
                elif target == "all":
                    sp1 = build_browser_spec(acc, self.app_cfg.global_cfg, app_mode=True)
                    launched.append((sp1, execute_launch(acc, sp1, self.state_store)))
                    sp2 = build_claude_desktop_spec(acc, self.app_cfg.global_cfg)
                    launched.append((sp2, execute_launch(acc, sp2, self.state_store)))
                elif target == "code":
                    chosen = str(backend or acc.claude_code.get("backend", "native"))
                    if chosen == "native":
                        sp = build_claude_code_native_spec(acc, self.app_cfg.global_cfg)
                    elif chosen == "docker":
                        sp = build_claude_code_docker_spec(acc, self.app_cfg.global_cfg)
                    else:
                        sp = build_claude_code_wsl_spec(acc, self.app_cfg.global_cfg)
                    creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
                    cmd = ["cmd.exe", "/k", *sp.command] if os.name == "nt" else sp.command
                    proc = subprocess.Popen(
                        cmd,
                        env=sp.env,
                        cwd=str(sp.cwd) if sp.cwd else None,
                        creationflags=creationflags,
                    )
                    rec = {
                        "kind": sp.kind,
                        "pid": proc.pid,
                        "profile_dir": str(sp.profile_dir) if sp.profile_dir else None,
                        "container_name": sp.container_name,
                        "wsl_distro": sp.wsl_distro,
                        "sandbox_active": sp.sandbox_active,
                        "sandbox_name": sp.sandbox_name,
                        "cdp_port": sp.cdp_port,
                        "started_at": now_iso(),
                    }
                    self.state_store.add_app(acc.account_id, rec)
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
                    self._emit_log(
                        "PASS",
                        f"[{acc.account_id}] IP 锁死通过 ({chk.actual_ip}, {chk.loc}/{chk.colo})，已启动 {sp.kind} (PID {rec.get('pid')})",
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
            secrets_values = {
                "relay_server": "127.0.0.1",
                "relay_password": "",
                "exit_server": "198.51.100.100",
                "exit_user": f"CHANGE_ME_{acc_id.upper()}_EXIT_USER",
                "exit_pass": f"CHANGE_ME_{acc_id.upper()}_EXIT_PASS",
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
    def deleteAccount(self, account_id: str) -> str:  # noqa: N802
        try:
            delete_account_profile(self.app_cfg.config_path, self.app_cfg.secrets_path, account_id)
            self._reload_config()
            self._emit_log("WARN", f"已从配置中移除账号：{account_id}")
            return json.dumps({"ok": True}, ensure_ascii=False)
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
        return render_sandboxie_section(acc, self.app_cfg.global_cfg, workspace_dir=ws)

    @Slot(str, result=str)
    def applySandboxieBox(self, account_id: str) -> str:  # noqa: N802
        try:
            acc = self.app_cfg.get_account(account_id)
            ws_raw = str(acc.claude_code.get("workspace_dir") or "").strip()
            ws = Path(ws_raw) if ws_raw and "[TARGET_PATH]" not in ws_raw else None
            res = ensure_sandboxie_box(acc, self.app_cfg.global_cfg, workspace_dir=ws, apply_live=True)
            self._emit_log("PASS" if res["applied"] else "WARN", f"[{account_id}] {res['detail']}")
            return json.dumps({"ok": bool(res["applied"] or res["snippet_path"]), **res}, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @Slot(str, result=str)
    def resetAccountProfile(self, account_id: str) -> str:  # noqa: N802
        try:
            acc = self.app_cfg.get_account(account_id)
            res = archive_and_reset_account_profile(acc, self.app_cfg.global_cfg, self.state_store)
            self._push_state()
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
            self._push_state()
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
        self.monitor_timer.stop()
        self.watchdog_timer.stop()
        for acc_id in list(self.app_cfg.accounts.keys()):
            stop_cdp_timezone_guard(acc_id)
        for worker in list(self._workers):
            if worker.isRunning():
                worker.wait(500)


class _DesktopWebPage(QWebEnginePage):
    """记录前端控制台错误到本地日志，方便排查且保持原生体验。"""

    def __init__(self, log_file: Path, parent: QObject | None = None) -> None:
        super().__init__(parent)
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

        self.web = QWebEngineView(self)
        page = _DesktopWebPage(
            self.bridge.app_cfg.global_cfg.runtime_dir / "logs" / "ui-console.log",
            self.web,
        )
        page.setBackgroundColor(QColor("#141413"))
        self.web.setPage(page)
        self.web.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)

        self.channel = QWebChannel(page)
        self.channel.registerObject("bridge", self.bridge)
        page.setWebChannel(self.channel)

        index_html = (UI_DIR / "index.html").resolve()
        self.web.setUrl(QUrl.fromLocalFile(str(index_html)))
        self.setCentralWidget(self.web)

        self._really_quit = False
        self._tray_notified = False
        self._tray: QSystemTrayIcon | None = None
        self._init_tray()
        self.bridge.stateUpdated.connect(lambda _: self._rebuild_tray_menu())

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
        if self._tray is not None:
            self._tray.hide()
        self.bridge.shutdown()
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if (
            not self._really_quit
            and self._tray is not None
            and self.bridge.app_cfg.global_cfg.minimize_to_tray
        ):
            event.ignore()
            self.hide()
            if not self._tray_notified:
                self._tray_notified = True
                self._tray.showMessage(
                    "Claude Safe 已最小化到托盘",
                    "CDP 原生时区守护、3s 防漏审计与 30s IP 漂移看门狗仍在后台运行，右键托盘可随时彻底退出。",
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
    if os.name == "nt":
        try:
            import ctypes

            hwnd = int(win.winId())
            user32 = ctypes.windll.user32
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE
            user32.SetForegroundWindow(hwnd)
        except Exception:
            pass


def launch_gui(
    config_path: Path | None = None,
    secrets_path: Path | None = None,
) -> int:
    """启动现代桌面客户端主事件循环。"""
    app = QApplication.instance() or QApplication(sys.argv)
    win = ClaudeIsoMainWindow(config_path=config_path, secrets_path=secrets_path)
    _force_show_window(win)
    QTimer.singleShot(180, lambda: _force_show_window(win))
    return int(app.exec())
