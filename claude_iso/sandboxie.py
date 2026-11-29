"""Sandboxie-Plus WFP 内核级网络与文件硬隔离集成引擎。"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Iterable

from .cdp_guard import cdp_client_port_range
from .config import AccountConfig, GlobalConfig
from .utils import PROJECT_ROOT, ensure_dir


def _query_win_service_running(service_name: str) -> bool:
    """毫秒级查询 Windows 服务/内核驱动是否处于 SERVICE_RUNNING(4) 状态（零子进程开销）。"""
    if os.name != "nt":
        return False
    try:
        import ctypes
        import ctypes.wintypes as wt

        SC_MANAGER_CONNECT = 0x0001  # noqa: N806
        SERVICE_QUERY_STATUS = 0x0004  # noqa: N806
        SERVICE_RUNNING = 4  # noqa: N806

        class _SERVICE_STATUS(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wt.DWORD),
                ("dwCurrentState", wt.DWORD),
                ("dwControlsAccepted", wt.DWORD),
                ("dwWin32ExitCode", wt.DWORD),
                ("dwServiceSpecificExitCode", wt.DWORD),
                ("dwCheckPoint", wt.DWORD),
                ("dwWaitHint", wt.DWORD),
            ]

        adv = ctypes.windll.advapi32
        adv.OpenSCManagerW.restype = wt.HANDLE
        adv.OpenServiceW.restype = wt.HANDLE
        scm = adv.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
        if not scm:
            raise OSError("OpenSCManagerW failed")
        try:
            svc = adv.OpenServiceW(scm, service_name, SERVICE_QUERY_STATUS)
            if not svc:
                return False
            try:
                st = _SERVICE_STATUS()
                if adv.QueryServiceStatus(svc, ctypes.byref(st)):
                    return int(st.dwCurrentState) == SERVICE_RUNNING
                return False
            finally:
                adv.CloseServiceHandle(svc)
        finally:
            adv.CloseServiceHandle(scm)
    except Exception:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            res = subprocess.run(
                ["sc.exe", "query", service_name],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=4,
                creationflags=creationflags,
            )
            return "RUNNING" in (res.stdout or "").upper()
        except Exception:
            return False


def check_sandboxie_driver_health() -> dict[str, Any]:
    """校验 Sandboxie 内核驱动 SbieDrv 与系统服务 SbieSvc 是否均处于 RUNNING 状态。"""
    if os.name != "nt":
        return {"drv_running": False, "svc_running": False, "healthy": False, "detail": "非 Windows 环境"}
    drv_ok = _query_win_service_running("SbieDrv")
    svc_ok = _query_win_service_running("SbieSvc")
    healthy = bool(drv_ok and svc_ok)
    if healthy:
        detail = "SbieDrv 内核驱动与 SbieSvc 服务均运行正常"
    elif not drv_ok and not svc_ok:
        detail = "SbieDrv 驱动与 SbieSvc 服务均未运行（请先启动 Sandboxie-Plus 或重启电脑）"
    elif not drv_ok:
        detail = "SbieDrv 内核驱动未运行（WFP 硬隔离无法生效）"
    else:
        detail = "SbieSvc 服务未运行（无法写入/重载沙盒策略）"
    return {
        "drv_running": drv_ok,
        "svc_running": svc_ok,
        "healthy": healthy,
        "detail": detail,
    }


def _detect_installer_path() -> str:
    bin_dir = PROJECT_ROOT / "bin"
    if bin_dir.is_dir():
        for cand in sorted(bin_dir.glob("Sandboxie-Plus*.exe"), reverse=True):
            if cand.is_file():
                return str(cand)
    return ""


def _detect_sandboxie_from_service_registry() -> Path | None:
    """从 Windows 服务注册表 SbieSvc\\ImagePath 动态发现任意自定义安装目录下的 Start.exe。"""
    if os.name != "nt":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SbieSvc",
        ) as key:
            raw_img, _ = winreg.QueryValueEx(key, "ImagePath")
        img_str = os.path.expandvars(str(raw_img or "")).strip().strip('"')
        if not img_str:
            return None
        # 兼容带参数或引号的 ImagePath，例如 `"D:\Custom\Sandboxie-Plus\SbieSvc.exe"`
        exe_part = img_str.split(".exe", 1)[0] + ".exe" if ".exe" in img_str.lower() else img_str
        cand = Path(exe_part).parent / "Start.exe"
        if cand.is_file():
            return cand
    except OSError:
        return None
    return None


def detect_sandboxie(global_cfg: GlobalConfig) -> dict[str, Any]:
    """探测本机 Sandboxie-Plus (Start.exe / SbieIni.exe / Sandboxie.ini) 与安装包状态。"""
    configured = (global_cfg.sandboxie_bin or "").strip()
    is_auto = not configured or configured.lower() == "auto" or "[TARGET_PATH]" in configured

    candidates: list[Path] = []
    if not is_auto:
        p = Path(os.path.expandvars(configured)).expanduser()
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        candidates.append(p)
    else:
        reg_start = _detect_sandboxie_from_service_registry()
        if reg_start is not None:
            candidates.append(reg_start)
        for raw in (
            r"C:\Program Files\Sandboxie-Plus\Start.exe",
            r"C:\Program Files (x86)\Sandboxie-Plus\Start.exe",
            r"C:\Program Files\Sandboxie\Start.exe",
        ):
            candidates.append(Path(raw))

    start_exe: Path | None = None
    for cand in candidates:
        if cand.is_file():
            start_exe = cand
            break

    # 仅在常见安装路径都未命中时，才回退扫描 PATH，避免无谓阻塞
    if start_exe is None and is_auto:
        found_which = shutil.which("Start.exe")
        if found_which and Path(found_which).is_file():
            start_exe = Path(found_which)

    sbie_ini_exe: Path | None = None
    if start_exe is not None:
        sibling = start_exe.parent / "SbieIni.exe"
        if sibling.is_file():
            sbie_ini_exe = sibling

    ini_configured = (global_cfg.sandboxie_ini_path or "").strip()
    ini_path: Path | None = None
    if ini_configured and ini_configured.lower() != "auto" and "[TARGET_PATH]" not in ini_configured:
        ini_path = Path(os.path.expandvars(ini_configured)).expanduser()
    else:
        win_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        portable_ini = (start_exe.parent / "Sandboxie.ini") if start_exe is not None else None
        if portable_ini is not None and portable_ini.is_file():
            ini_path = portable_ini
        else:
            ini_path = win_dir / "Sandboxie.ini"

    driver = (
        check_sandboxie_driver_health()
        if start_exe is not None
        else {"drv_running": False, "svc_running": False, "healthy": False, "detail": "未安装 Sandboxie-Plus"}
    )
    return {
        "installed": start_exe is not None,
        "start_exe": str(start_exe) if start_exe else "",
        "sbie_ini_exe": str(sbie_ini_exe) if sbie_ini_exe else "",
        "ini_path": str(ini_path) if ini_path else "",
        "installer_path": "" if start_exe is not None else _detect_installer_path(),
        "drv_running": driver["drv_running"],
        "svc_running": driver["svc_running"],
        "driver_healthy": driver["healthy"],
        "driver_detail": driver["detail"],
    }


def build_sandboxie_entries(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
    other_account_ids: Iterable[str] | None = None,
) -> tuple[str, list[tuple[str, str, bool]]]:
    """返回 (box_name, [(key, value, is_append), ...])，用于 WFP 防漏与配置文件渲染。"""
    box_name = account.sandbox_name or f"ClaudeIso_{account.account_id}"
    border_hex = account.accent_color or "#D97757"
    profiles_root = (global_cfg.runtime_dir / "profiles").resolve()
    acc_profile_root = (profiles_root / account.account_id).resolve()

    entries: list[tuple[str, str, bool]] = [
        ("Enabled", "y", False),
        ("ConfigLevel", "10", False),
        ("AutoRecover", "n", False),
        ("BlockNetworkFiles", "y", False),
        ("BoxNameTitle", "y", False),
        ("BorderColor", f"{border_hex},on,4", False),
        (
            "NetworkAccess",
            f"*,Allow;Address=127.0.0.1;Port={account.mihomo_port};Protocol=TCP",
            True,
        ),
    ]
    if account.cdp_timezone_override and account.cdp_port > 0:
        # Sandboxie WFP 校验的是对端源端口：精确放行该账号 CDP 守护专属 32 端口源端口段（绝不放开全量 localhost）
        cdp_src_start, cdp_src_end = cdp_client_port_range(account.cdp_port)
        entries.append(
            (
                "NetworkAccess",
                f"*,Allow;Address=127.0.0.1;Port={cdp_src_start}-{cdp_src_end};Protocol=TCP",
                True,
            )
        )
    # 关键：WFP 默认拒绝其他一切 TCP / UDP（拦截 WebRTC STUN/TURN、QUIC 与跨账号端口访问）
    entries.append(("NetworkAccess", "*,Block", True))

    # 放行该账号专属持久目录与指定 Claude Code 项目工作区
    entries.append(("OpenFilePath", f"{acc_profile_root}\\*", True))
    if workspace_dir is not None and "[TARGET_PATH]" not in str(workspace_dir):
        ws_resolved = workspace_dir.resolve()
        entries.append(("OpenFilePath", f"{ws_resolved}\\*", True))

    # 封堵宿主机默认浏览器、Claude/SSH 凭据以及本项目密钥/代理/运行态/归档目录，彻底防止串号与越权读凭据
    project_cfg_dir = str((PROJECT_ROOT / "config").resolve())
    mihomo_runtime_dir = str((global_cfg.runtime_dir / "mihomo").resolve())
    state_runtime_dir = str((global_cfg.runtime_dir / "state").resolve())
    archives_runtime_dir = str((global_cfg.runtime_dir / "archives").resolve())
    diagnostics_runtime_dir = str((global_cfg.runtime_dir / "diagnostics").resolve())
    logs_runtime_dir = str((global_cfg.runtime_dir / "logs").resolve())
    closed_paths: list[str] = [
        r"%LOCALAPPDATA%\Google\Chrome\User Data",
        r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
        r"%APPDATA%\Claude",
        r"%LOCALAPPDATA%\Claude",
        r"%LOCALAPPDATA%\AnthropicClaude",
        r"%USERPROFILE%\.claude",
        r"%USERPROFILE%\.claude.json",
        r"%USERPROFILE%\.ssh",
        project_cfg_dir,
        mihomo_runtime_dir,
        state_runtime_dir,
        archives_runtime_dir,
        diagnostics_runtime_dir,
        logs_runtime_dir,
    ]
    # 逐一封禁其他账号的 Profile 目录（注意：不可封禁父目录 runtime/profiles，否则 ClosedFilePath 会覆盖自身 OpenFilePath）
    self_lower = account.account_id.strip().lower()
    sibling_names: dict[str, str] = {}
    if profiles_root.is_dir():
        try:
            for child in sorted(profiles_root.iterdir(), key=lambda p: p.name.lower()):
                if child.is_dir():
                    low = child.name.lower()
                    if low != self_lower:
                        sibling_names[low] = child.name
        except OSError:
            pass
    for other_id in other_account_ids or ():
        cleaned = str(other_id or "").strip()
        if cleaned and cleaned.lower() != self_lower:
            sibling_names.setdefault(cleaned.lower(), cleaned)
    for _, sib_name in sorted(sibling_names.items()):
        closed_paths.append(str((profiles_root / sib_name).resolve()))

    for closed in closed_paths:
        entries.append(("ClosedFilePath", closed, True))

    return box_name, entries


def render_sandboxie_section(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
    other_account_ids: Iterable[str] | None = None,
) -> str:
    """渲染指定账号的 Sandboxie-Plus WFP 配置片段（含全局内核 WFP 开关 [GlobalSettings]）。"""
    box_name, entries = build_sandboxie_entries(
        account,
        global_cfg,
        workspace_dir=workspace_dir,
        other_account_ids=other_account_ids,
    )
    lines = [
        f"# 自动生成 WFP 硬隔离沙盒配置 | account={account.account_id} | mihomo=127.0.0.1:{account.mihomo_port}",
        "[GlobalSettings]",
        "NetworkEnableWFP=y",
        "",
        f"[{box_name}]",
    ]
    for key, val, _ in entries:
        lines.append(f"{key}={val}")
    return "\n".join(lines) + "\n"


def write_sandboxie_snippet(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
    other_account_ids: Iterable[str] | None = None,
) -> Path:
    """将 Sandboxie INI 配置片段落盘到 runtime/sandboxie/<acc>.ini。"""
    out_dir = ensure_dir(global_cfg.runtime_dir / "sandboxie")
    snippet_path = out_dir / f"{account.account_id}.ini"
    snippet_path.write_text(
        render_sandboxie_section(
            account,
            global_cfg,
            workspace_dir=workspace_dir,
            other_account_ids=other_account_ids,
        ),
        encoding="utf-8",
    )
    return snippet_path


def ensure_sandboxie_box(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
    apply_live: bool = True,
    force_rewrite: bool = False,
    other_account_ids: Iterable[str] | None = None,
) -> dict[str, Any]:
    """生成 Sandboxie 配置片段，并在规则变更或未生效时才实时写入并校验 /reload（避免每次启动重复 19 次外部调用）。"""
    out_dir = ensure_dir(global_cfg.runtime_dir / "sandboxie")
    snippet_path = out_dir / f"{account.account_id}.ini"
    prev_snippet = snippet_path.read_text(encoding="utf-8", errors="replace") if snippet_path.is_file() else ""
    new_snippet = render_sandboxie_section(
        account,
        global_cfg,
        workspace_dir=workspace_dir,
        other_account_ids=other_account_ids,
    )
    if new_snippet != prev_snippet:
        snippet_path.write_text(new_snippet, encoding="utf-8")

    info = detect_sandboxie(global_cfg)
    box_name, entries = build_sandboxie_entries(
        account,
        global_cfg,
        workspace_dir=workspace_dir,
        other_account_ids=other_account_ids,
    )

    if not info["installed"] or not apply_live or not info["sbie_ini_exe"]:
        return {
            "installed": info["installed"],
            "applied": False,
            "needs_admin": False,
            "box_name": box_name,
            "snippet_path": str(snippet_path),
            "detail": "未安装 Sandboxie-Plus 或跳过实时写入，已导出 INI 片段。",
        }

    sbie_ini = info["sbie_ini_exe"]
    start_exe = info["start_exe"]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

    # 性能与防覆盖优化：若配置快照未变且实时反查全局 WFP 与沙盒规则均已生效，直接跳过 19 次重复写入
    expected_cdp = account.cdp_port if (account.cdp_timezone_override and account.cdp_port > 0) else None
    if not force_rewrite and prev_snippet == new_snippet:
        live_chk = verify_sandboxie_wfp_rules(
            box_name,
            sbie_ini,
            account.mihomo_port,
            expected_cdp_port=expected_cdp,
        )
        if live_chk.get("ok"):
            return {
                "installed": True,
                "applied": True,
                "skipped_rewrite": True,
                "wfp_verified": True,
                "wfp_reason": str(live_chk.get("reason") or ""),
                "needs_admin": False,
                "box_name": box_name,
                "snippet_path": str(snippet_path),
                "detail": f"沙盒 [{box_name}] WFP 策略未变更且已生效，已跳过重复重写。",
            }

    # 1) 关键：Sandboxie 驱动仅从 [GlobalSettings] 读取 NetworkEnableWFP=y（必须写全局节）
    res_global_wfp = subprocess.run(
        [sbie_ini, "set", "GlobalSettings", "NetworkEnableWFP", "y"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        creationflags=creationflags,
    )
    if res_global_wfp.returncode != 0:
        err_msg = (res_global_wfp.stderr or res_global_wfp.stdout or "").strip() or f"exit={res_global_wfp.returncode}"
        return {
            "installed": True,
            "applied": False,
            "needs_admin": True,
            "box_name": box_name,
            "snippet_path": str(snippet_path),
            "detail": f"写入 [GlobalSettings] NetworkEnableWFP=y 失败 ({err_msg})；已保存片段：{snippet_path}",
        }

    # 2) 清除多值策略键与历史遗留的单盒 NetworkEnableWFP，确保端口更改后旧规则不残留
    for clear_key in ("NetworkEnableWFP", "NetworkAccess", "OpenFilePath", "ClosedFilePath"):
        subprocess.run(
            [sbie_ini, "set", box_name, clear_key, ""],
            capture_output=True,
            text=True,
            check=False,
            creationflags=creationflags,
        )

    for key, val, is_append in entries:
        verb = "append" if is_append else "set"
        res = subprocess.run(
            [sbie_ini, verb, box_name, key, val],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            creationflags=creationflags,
        )
        if res.returncode != 0:
            err_msg = (res.stderr or res.stdout or "").strip() or f"exit={res.returncode}"
            return {
                "installed": True,
                "applied": False,
                "needs_admin": True,
                "box_name": box_name,
                "snippet_path": str(snippet_path),
                "detail": f"写入 Sandboxie.ini 需要权限或 SbieSvc 未运行 ({err_msg})；已保存片段：{snippet_path}",
            }

    if start_exe:
        reload_res = subprocess.run(
            [start_exe, "/reload"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            creationflags=creationflags,
        )
        if reload_res.returncode != 0:
            err_msg = (reload_res.stderr or reload_res.stdout or "").strip() or f"exit={reload_res.returncode}"
            return {
                "installed": True,
                "applied": False,
                "needs_admin": True,
                "box_name": box_name,
                "snippet_path": str(snippet_path),
                "detail": f"重载 Sandboxie 配置 (/reload) 失败 ({err_msg})，策略可能尚未生效。",
            }

    return {
        "installed": True,
        "applied": True,
        "skipped_rewrite": False,
        "needs_admin": False,
        "box_name": box_name,
        "snippet_path": str(snippet_path),
        "detail": f"已实时写入并重载沙盒 [{box_name}]（全局 WFP + 仅放行 127.0.0.1:{account.mihomo_port}）。",
    }


def verify_sandboxie_wfp_rules(
    box_name: str,
    sbie_ini_exe: Path | str,
    expected_port: int,
    expected_cdp_port: int | None = None,
) -> dict[str, Any]:
    """向 SbieIni.exe 实时反查全局内核 WFP 开关（[GlobalSettings]）与账号沙盒网络阻断白名单（拒绝任何预期外放行规则）。"""
    ini_bin = Path(sbie_ini_exe)
    if not ini_bin.is_file():
        return {"ok": False, "wfp_enabled": False, "rules": [], "reason": "未找到 SbieIni.exe，无法核验已生效的 WFP 策略"}
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

    def _q(section: str, key: str) -> tuple[int, list[str]]:
        res = subprocess.run(
            [str(ini_bin), "query", section, key],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5,
            creationflags=creationflags,
        )
        lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        return res.returncode, lines

    # 关键：必须校验 [GlobalSettings] 下的 NetworkEnableWFP=y，驱动只读全局节
    rc_wfp, wfp_vals = _q("GlobalSettings", "NetworkEnableWFP")
    if rc_wfp != 0 or not any(v.lower() == "y" for v in wfp_vals):
        return {
            "ok": False,
            "wfp_enabled": False,
            "rules": [],
            "reason": "Sandboxie 全局配置 [GlobalSettings] 未启用 NetworkEnableWFP=y，内核 WFP 过滤未生效",
        }

    rc_net, net_vals = _q(box_name, "NetworkAccess")
    if rc_net != 0 or not net_vals:
        return {"ok": False, "wfp_enabled": True, "rules": [], "reason": f"沙盒 [{box_name}] 缺少 NetworkAccess 规则"}

    norm = lambda s: s.replace(" ", "").lower()
    expected_mihomo_rule = f"*,allow;address=127.0.0.1;port={int(expected_port)};protocol=tcp"
    allowed_set = {"*,block", expected_mihomo_rule}
    if expected_cdp_port is not None and int(expected_cdp_port) > 0:
        c_start, c_end = cdp_client_port_range(int(expected_cdp_port))
        allowed_set.add(f"*,allow;address=127.0.0.1;port={c_start}-{c_end};protocol=tcp")

    norm_vals = [norm(v) for v in net_vals]
    has_default_block = "*,block" in norm_vals
    has_expected_port = expected_mihomo_rule in norm_vals
    unexpected_rules = [raw for raw, nv in zip(net_vals, norm_vals) if nv not in allowed_set]

    if not has_default_block:
        return {"ok": False, "wfp_enabled": True, "rules": net_vals, "reason": f"沙盒 [{box_name}] 缺少默认阻断规则 NetworkAccess=*,Block"}
    if not has_expected_port:
        return {"ok": False, "wfp_enabled": True, "rules": net_vals, "reason": f"沙盒 [{box_name}] 未放行专属代理端口 127.0.0.1:{expected_port}"}
    if unexpected_rules:
        return {
            "ok": False,
            "wfp_enabled": True,
            "rules": net_vals,
            "reason": f"沙盒 [{box_name}] 存在预期外的 NetworkAccess 规则（可能破坏出站收口）：{'; '.join(unexpected_rules)}",
        }

    return {
        "ok": True,
        "wfp_enabled": True,
        "rules": net_vals,
        "reason": f"全局内核 WFP ([GlobalSettings]=y) 与严格白名单 (默认 *,Block，仅放行 :{expected_port}) 核验通过",
    }


def parse_sandboxie_listpids(output: str) -> list[int]:
    """解析 `Start.exe /box:<name> /listpids` 输出（首行为进程数量，后续每行为一个 PID）。"""
    nums: list[int] = []
    for raw in (output or "").splitlines():
        token = raw.strip()
        if token.isdigit():
            nums.append(int(token))
    if not nums:
        return []
    count = nums[0]
    if count <= 0:
        return []
    return [pid for pid in nums[1 : 1 + count] if pid > 0]


def list_sandboxie_box_pids(box_name: str, start_exe: Path | str) -> list[int] | None:
    """查询指定 Sandboxie 沙盒内当前活跃 PID；查询超时或命令失败返回 None（与明确为空 [] 严格区分防误杀）。"""
    exe = Path(start_exe)
    if not exe.is_file():
        return None
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        res = subprocess.run(
            [str(exe), f"/box:{box_name}", "/listpids"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5,
            creationflags=creationflags,
        )
        if res.returncode != 0:
            return None
        return parse_sandboxie_listpids(res.stdout)
    except Exception:
        return None


def _get_pid_process_name(pid: int) -> str:
    """获取指定 PID 的进程镜像名（小写），用于精确核验本次启动的目标应用是否入笼。"""
    try:
        import psutil  # type: ignore

        return str(psutil.Process(pid).name() or "").strip().lower()
    except Exception:
        pass
    if os.name == "nt":
        try:
            import ctypes
            import ctypes.wintypes as wt

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000  # noqa: N806
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = wt.HANDLE
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if h:
                try:
                    buf = ctypes.create_unicode_buffer(512)
                    size = wt.DWORD(512)
                    if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                        return Path(buf.value).name.lower()
                finally:
                    k32.CloseHandle(h)
        except Exception:
            pass
    return ""


def verify_box_process_containment(
    box_name: str,
    start_exe: Path | str,
    timeout_sec: float = 5.0,
    poll_interval: float = 0.2,
    expected_exe_names: tuple[str, ...] | list[str] | None = None,
    before_pids: set[int] | None = None,
) -> dict[str, Any]:
    """启动后实测反查指定沙盒内是否真正落入了本次目标进程（避免已有其他应用进程造成假通过）。"""
    norm_expected = tuple(n.strip().lower() for n in (expected_exe_names or ()) if n and n.strip())
    prior = set(before_pids or ())
    deadline = time.monotonic() + max(0.2, timeout_sec)
    last_pids: list[int] = []

    while time.monotonic() <= deadline:
        queried = list_sandboxie_box_pids(box_name, start_exe)
        if queried is not None:
            last_pids = queried
        if queried:
            if not norm_expected:
                new_pids = [p for p in last_pids if p not in prior] if prior else last_pids
                if new_pids:
                    return {
                        "verified": True,
                        "pids": last_pids,
                        "matched_pids": new_pids,
                        "detail": f"已实测确认 {len(new_pids)} 个新进程落入沙盒 [{box_name}]",
                    }
            else:
                matched_pids: list[int] = []
                for pid in last_pids:
                    pname = _get_pid_process_name(pid)
                    if pname and any(pname == exp or Path(pname).stem == Path(exp).stem for exp in norm_expected):
                        matched_pids.append(pid)
                if matched_pids:
                    new_matched = [p for p in matched_pids if p not in prior]
                    reused = len(new_matched) == 0
                    return {
                        "verified": True,
                        "pids": last_pids,
                        "matched_pids": new_matched or matched_pids,
                        "reused_existing": reused,
                        "detail": (
                            f"已确认目标应用 ({'/'.join(norm_expected)}) 在沙盒 [{box_name}] 中复用已有实例（{len(matched_pids)} 进程）"
                            if reused
                            else f"已实测确认新启动目标应用 ({'/'.join(norm_expected)}) 落入沙盒 [{box_name}]（新增 {len(new_matched)} 进程）"
                        ),
                    }
        time.sleep(poll_interval)

    target_desc = f"目标进程 {'/'.join(norm_expected)}" if norm_expected else "目标进程"
    return {
        "verified": False,
        "pids": last_pids,
        "matched_pids": [],
        "reused_existing": False,
        "detail": f"等待 {timeout_sec:.1f}s 后未在沙盒 [{box_name}] 内检测到 {target_desc}",
    }


def wrap_command_with_sandboxie(cmd: list[str], box_name: str, start_exe: Path | str) -> list[str]:
    """使用 Sandboxie Start.exe /box:<box_name> 包装目标启动命令。"""
    return [str(start_exe), f"/box:{box_name}", *cmd]


def terminate_sandboxie_box(box_name: str, start_exe: Path | str) -> bool:
    """终止指定 Sandboxie 沙盒中的全部进程。"""
    exe = Path(start_exe)
    if not exe.is_file():
        return False
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    res = subprocess.run(
        [str(exe), f"/box:{box_name}", "/terminate"],
        capture_output=True,
        text=True,
        check=False,
        timeout=8,
        creationflags=creationflags,
    )
    return res.returncode == 0


def delete_sandboxie_box_contents(box_name: str, start_exe: Path | str) -> bool:
    """清空指定 Sandboxie 沙盒内残留缓存与虚拟注册表（一键洗白换机时调用）。"""
    exe = Path(start_exe)
    if not exe.is_file():
        return False
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    terminate_sandboxie_box(box_name, exe)
    res = subprocess.run(
        [str(exe), f"/box:{box_name}", "delete_sandbox_silent"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
        creationflags=creationflags,
    )
    return res.returncode == 0
