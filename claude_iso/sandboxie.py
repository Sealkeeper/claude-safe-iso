"""Sandboxie-Plus WFP 内核级网络与文件硬隔离集成引擎。"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config import AccountConfig, GlobalConfig
from .utils import PROJECT_ROOT, ensure_dir


def _detect_installer_path() -> str:
    candidates = [
        Path(r"D:\software\Sandboxie-Plus-x64-v1.19.1.exe"),
        PROJECT_ROOT / "bin" / "Sandboxie-Plus-x64-v1.19.1.exe",
    ]
    for c in candidates:
        if c.is_file():
            return str(c)
    soft_dir = Path(r"D:\software")
    if soft_dir.is_dir():
        for found in sorted(soft_dir.glob("Sandboxie-Plus*.exe"), reverse=True):
            if found.is_file():
                return str(found)
    return ""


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
        for raw in (
            r"D:\software\Sandboxie-Plus\Start.exe",
            r"C:\Program Files\Sandboxie-Plus\Start.exe",
            r"C:\Program Files (x86)\Sandboxie-Plus\Start.exe",
            r"C:\Program Files\Sandboxie\Start.exe",
        ):
            candidates.append(Path(raw))
        found_which = shutil.which("Start.exe")
        if found_which:
            candidates.append(Path(found_which))

    start_exe: Path | None = None
    for cand in candidates:
        if cand.is_file():
            start_exe = cand
            break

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
        ini_candidates: list[Path] = []
        if start_exe is not None:
            ini_candidates.append(start_exe.parent / "Sandboxie.ini")
        win_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        ini_candidates.append(win_dir / "Sandboxie.ini")
        for ic in ini_candidates:
            if ic.is_file():
                ini_path = ic
                break
        if ini_path is None:
            ini_path = win_dir / "Sandboxie.ini"

    return {
        "installed": start_exe is not None,
        "start_exe": str(start_exe) if start_exe else "",
        "sbie_ini_exe": str(sbie_ini_exe) if sbie_ini_exe else "",
        "ini_path": str(ini_path) if ini_path else "",
        "installer_path": _detect_installer_path(),
    }


def build_sandboxie_entries(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
) -> tuple[str, list[tuple[str, str, bool]]]:
    """返回 (box_name, [(key, value, is_append), ...])，用于 WFP 防漏与配置文件渲染。"""
    box_name = account.sandbox_name or f"ClaudeIso_{account.account_id}"
    border_hex = account.accent_color or "#D97757"
    acc_profile_root = (global_cfg.runtime_dir / "profiles" / account.account_id).resolve()

    entries: list[tuple[str, str, bool]] = [
        ("Enabled", "y", False),
        ("ConfigLevel", "10", False),
        ("AutoRecover", "n", False),
        ("BlockNetworkFiles", "y", False),
        ("BoxNameTitle", "y", False),
        ("BorderColor", f"{border_hex},ttl", False),
        ("NetworkEnableWFP", "y", False),
        (
            "NetworkAccess",
            f"*,Allow;Address=127.0.0.1;Port={account.mihomo_port};Protocol=TCP",
            True,
        ),
    ]
    if account.cdp_timezone_override and account.cdp_port > 0:
        entries.append(
            (
                "NetworkAccess",
                f"*,Allow;Address=127.0.0.1;Port={account.cdp_port};Protocol=TCP",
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

    # 封堵宿主机默认浏览器与 Claude 个人配置，彻底防止串号
    for closed in (
        r"%LOCALAPPDATA%\Google\Chrome\User Data",
        r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
        r"%APPDATA%\Claude",
        r"%USERPROFILE%\.claude",
    ):
        entries.append(("ClosedFilePath", closed, True))

    return box_name, entries


def render_sandboxie_section(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
) -> str:
    """渲染指定账号的 Sandboxie-Plus WFP 配置片段。"""
    box_name, entries = build_sandboxie_entries(account, global_cfg, workspace_dir=workspace_dir)
    lines = [
        f"# 自动生成 WFP 硬隔离沙盒配置 | account={account.account_id} | mihomo=127.0.0.1:{account.mihomo_port}",
        f"[{box_name}]",
    ]
    for key, val, _ in entries:
        lines.append(f"{key}={val}")
    return "\n".join(lines) + "\n"


def write_sandboxie_snippet(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
) -> Path:
    """将 Sandboxie INI 配置片段落盘到 runtime/sandboxie/<acc>.ini。"""
    out_dir = ensure_dir(global_cfg.runtime_dir / "sandboxie")
    snippet_path = out_dir / f"{account.account_id}.ini"
    snippet_path.write_text(
        render_sandboxie_section(account, global_cfg, workspace_dir=workspace_dir),
        encoding="utf-8",
    )
    return snippet_path


def ensure_sandboxie_box(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workspace_dir: Path | None = None,
    apply_live: bool = True,
) -> dict[str, Any]:
    """生成 Sandboxie 配置片段，并在检测到 SbieIni.exe 时自动写入/重载沙盒策略。"""
    snippet_path = write_sandboxie_snippet(account, global_cfg, workspace_dir=workspace_dir)
    info = detect_sandboxie(global_cfg)
    box_name, entries = build_sandboxie_entries(account, global_cfg, workspace_dir=workspace_dir)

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

    # 先清除多值策略键再重新写入，确保端口更改后旧规则不会残留
    for clear_key in ("NetworkAccess", "OpenFilePath", "ClosedFilePath"):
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
        subprocess.run(
            [start_exe, "/reload"],
            capture_output=True,
            text=True,
            check=False,
            creationflags=creationflags,
        )

    return {
        "installed": True,
        "applied": True,
        "needs_admin": False,
        "box_name": box_name,
        "snippet_path": str(snippet_path),
        "detail": f"已实时写入并重载沙盒 [{box_name}]（WFP 仅放行 127.0.0.1:{account.mihomo_port}）。",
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
