"""按账号一键启动隔离环境：Chrome / Edge、Claude Desktop、Claude Code (Docker / WSL2)。"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .cdp_guard import (
    start_cdp_timezone_guard,
    start_detached_cdp_guard,
    stop_cdp_timezone_guard,
)
from .config import AccountConfig, GlobalConfig
from .sandboxie import (
    detect_sandboxie,
    ensure_sandboxie_box,
    list_sandboxie_box_pids,
    terminate_sandboxie_box,
    verify_box_process_containment,
    verify_sandboxie_wfp_rules,
    wrap_command_with_sandboxie,
)
from .utils import (
    PROJECT_ROOT,
    LauncherError,
    StateStore,
    ensure_dir,
    now_iso,
    resolve_binary,
    terminate_pid,
)


@dataclass(frozen=True)
class LaunchSpec:
    kind: str
    command: list[str]
    env: dict[str, str]
    profile_dir: Path | None
    interactive: bool = False
    container_name: str | None = None
    wsl_distro: str | None = None
    cwd: Path | None = None
    notes: tuple[str, ...] = ()
    sandbox_active: bool = False
    sandbox_name: str | None = None
    cdp_port: int | None = None
    deferred_url: str | None = None


def _windows_env_path(var: str, *parts: str) -> Path | None:
    base = os.environ.get(var)
    if not base:
        return None
    return Path(base).joinpath(*parts)


def resolve_chrome_bin(global_cfg: GlobalConfig) -> Path:
    fallbacks = [
        p
        for p in (
            _windows_env_path("ProgramFiles", "Google", "Chrome", "Application", "chrome.exe"),
            _windows_env_path("ProgramFiles(x86)", "Google", "Chrome", "Application", "chrome.exe"),
            _windows_env_path("LOCALAPPDATA", "Google", "Chrome", "Application", "chrome.exe"),
        )
        if p is not None
    ]
    return resolve_binary(
        configured=global_cfg.chrome_bin,
        fallback_paths=fallbacks,
        exe_names=["chrome.exe", "chrome"],
        label="Chrome",
        config_key="global.chrome_bin",
    )


def resolve_edge_bin(global_cfg: GlobalConfig) -> Path:
    fallbacks = [
        p
        for p in (
            _windows_env_path("ProgramFiles(x86)", "Microsoft", "Edge", "Application", "msedge.exe"),
            _windows_env_path("ProgramFiles", "Microsoft", "Edge", "Application", "msedge.exe"),
            _windows_env_path("LOCALAPPDATA", "Microsoft", "Edge", "Application", "msedge.exe"),
        )
        if p is not None
    ]
    return resolve_binary(
        configured=global_cfg.edge_bin,
        fallback_paths=fallbacks,
        exe_names=["msedge.exe", "msedge"],
        label="Microsoft Edge",
        config_key="global.edge_bin",
    )


def resolve_claude_desktop_bin(global_cfg: GlobalConfig) -> Path:
    fallbacks = [
        p
        for p in (
            _windows_env_path("LOCALAPPDATA", "Microsoft", "WindowsApps", "claude-desktop.exe"),
            _windows_env_path("LOCALAPPDATA", "AnthropicClaude", "claude.exe"),
            _windows_env_path("LOCALAPPDATA", "Claude", "Claude.exe"),
            _windows_env_path("LOCALAPPDATA", "Programs", "claude-desktop", "Claude.exe"),
            _windows_env_path("LOCALAPPDATA", "Programs", "Claude", "Claude.exe"),
            _windows_env_path("LOCALAPPDATA", "Programs", "Anthropic", "Claude.exe"),
            _windows_env_path("ProgramFiles", "Claude", "Claude.exe"),
        )
        if p is not None
    ]
    return resolve_binary(
        configured=global_cfg.claude_desktop_bin,
        fallback_paths=fallbacks,
        exe_names=["claude-desktop.exe", "claude.exe", "Claude.exe"],
        label="Claude Desktop",
        config_key="global.claude_desktop_bin",
    )


def _format_accept_languages(language: str) -> str:
    lang = language.strip()
    if "," in lang:
        return lang
    if "-" in lang:
        primary = lang.split("-", 1)[0]
        return f"{lang},{primary}"
    return lang


def seed_chromium_preferences(profile_dir: Path, language: str) -> Path:
    """预写入 Chromium Default/Preferences，加固 WebRTC 防漏与语言首选项（保留已有数据）。"""
    default_dir = ensure_dir(profile_dir / "Default")
    prefs_path = default_dir / "Preferences"
    data: dict[str, Any] = {}
    if prefs_path.is_file():
        try:
            loaded = json.loads(prefs_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            data = {}

    accept_langs = _format_accept_languages(language)

    intl = data.setdefault("intl", {})
    if isinstance(intl, dict):
        intl["accept_languages"] = accept_langs

    webrtc = data.setdefault("webrtc", {})
    if isinstance(webrtc, dict):
        webrtc["ip_handling_policy"] = "disable_non_proxied_udp"
        webrtc["multiple_routes_enabled"] = False
        webrtc["nonproxied_udp_enabled"] = False

    net = data.setdefault("net", {})
    if isinstance(net, dict):
        # 2 = 禁止后台 DNS 预解析，避免绕过代理泄露域名请求
        net["network_prediction_options"] = 2

    prefs_path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return prefs_path


def _base_proxy_env(account: AccountConfig) -> dict[str, str]:
    http_proxy = f"http://127.0.0.1:{account.mihomo_port}"
    socks_proxy = f"socks5h://127.0.0.1:{account.mihomo_port}"
    env = dict(os.environ)
    env.update(
        {
            "HTTP_PROXY": http_proxy,
            "HTTPS_PROXY": http_proxy,
            "ALL_PROXY": socks_proxy,
            "http_proxy": http_proxy,
            "https_proxy": http_proxy,
            "all_proxy": socks_proxy,
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
            "TZ": account.timezone,
            "LANG": account.locale,
            "LC_ALL": account.locale,
        }
    )
    return env


def _apply_sandbox_wrapper(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    cmd: list[str],
    workspace_dir: Path | None = None,
    dry_run: bool = False,
    other_account_ids: Iterable[str] | None = None,
) -> tuple[list[str], bool, str | None, list[str]]:
    """按 sandbox_mode (auto/sandboxie/process) 自动应用 Sandboxie-Plus WFP 硬隔离包装。"""
    mode = (account.sandbox_mode or "auto").strip().lower()
    box_name = account.sandbox_name or f"ClaudeIso_{account.account_id}"
    if mode == "process":
        return cmd, False, None, []

    sb = detect_sandboxie(global_cfg)
    if sb["installed"] and sb["start_exe"]:
        notes: list[str] = []
        if not dry_run:
            if not sb.get("driver_healthy"):
                raise LauncherError(
                    f"Sandboxie 内核驱动未运行，已中止启动防裸奔："
                    f"{sb.get('driver_detail') or 'SbieDrv/SbieSvc 未就绪'}"
                )
            apply_res = ensure_sandboxie_box(
                account,
                global_cfg,
                workspace_dir=workspace_dir,
                apply_live=True,
                other_account_ids=other_account_ids,
            )
            if not apply_res.get("applied"):
                raise LauncherError(
                    f"沙盒 [{box_name}] WFP 策略写入失败，已中止启动防裸奔：{apply_res.get('detail')}"
                )
            notes.append(str(apply_res["detail"]))
            if apply_res.get("wfp_verified"):
                if apply_res.get("wfp_reason"):
                    notes.append(str(apply_res["wfp_reason"]))
            elif sb.get("sbie_ini_exe"):
                expected_cdp = account.cdp_port if (account.cdp_timezone_override and account.cdp_port > 0) else None
                wfp_chk = verify_sandboxie_wfp_rules(
                    box_name,
                    sb["sbie_ini_exe"],
                    account.mihomo_port,
                    expected_cdp_port=expected_cdp,
                )
                if not wfp_chk.get("ok"):
                    raise LauncherError(
                        f"沙盒 [{box_name}] WFP 实时核验未通过，已中止启动：{wfp_chk.get('reason')}"
                    )
                notes.append(str(wfp_chk["reason"]))
        else:
            notes.append(f"将启用 Sandboxie-Plus WFP 沙盒 [{box_name}]")
        wrapped = wrap_command_with_sandboxie(cmd, box_name, sb["start_exe"])
        return wrapped, True, box_name, notes

    if mode == "sandboxie" and not dry_run:
        raise LauncherError(
            f"账号 {account.account_id} 已强制要求 Sandboxie WFP 硬隔离 (sandbox_mode=sandboxie)，"
            "但本机未检测到 Sandboxie-Plus。请先运行安装包或改用 sandbox_mode: auto。"
        )
    return (
        cmd,
        False,
        None,
        ["未检测到 Sandboxie-Plus，当前已降级为进程级隔离（安装 Sandboxie-Plus 后自动升级 WFP 硬隔离）"],
    )


def build_browser_spec(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    browser_kind: str | None = None,
    url_override: str | None = None,
    extra_args: list[str] | None = None,
    dry_run: bool = False,
    app_mode: bool = False,
    other_account_ids: Iterable[str] | None = None,
) -> LaunchSpec:
    """构建隔离的 Windows 原生 Chrome / Edge 启动命令（支持无边框独立 Web App 与 CDP 原生时区）。"""
    kind = (browser_kind or str(account.browser.get("default", "chrome"))).strip().lower()
    if kind not in ("chrome", "edge"):
        raise LauncherError(f"不支持的浏览器类型：{kind}（仅支持 chrome 或 edge）")

    if dry_run:
        try:
            exe = resolve_chrome_bin(global_cfg) if kind == "chrome" else resolve_edge_bin(global_cfg)
        except LauncherError:
            exe = Path(f"[TARGET_PATH]/{'chrome.exe' if kind == 'chrome' else 'msedge.exe'}")
    else:
        exe = resolve_chrome_bin(global_cfg) if kind == "chrome" else resolve_edge_bin(global_cfg)

    profile_dir = (global_cfg.runtime_dir / "profiles" / account.account_id / kind).resolve()
    if not dry_run:
        ensure_dir(profile_dir)
        seed_chromium_preferences(profile_dir, account.language)

    proxy_server = f"{global_cfg.browser_proxy_scheme}://127.0.0.1:{account.mihomo_port}"
    accept_lang = _format_accept_languages(account.language)

    cmd = [
        str(exe),
        f"--user-data-dir={profile_dir}",
        f"--proxy-server={proxy_server}",
        "--proxy-bypass-list=127.0.0.1;localhost",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        f"--lang={account.language}",
        f"--accept-lang={accept_lang}",
        "--no-first-run",
        "--no-default-browser-check",
    ]

    notes: list[str] = []
    cdp_port: int | None = None
    if account.cdp_timezone_override and account.cdp_port > 0:
        cdp_port = account.cdp_port
        cmd.extend(
            [
                "--remote-debugging-address=127.0.0.1",
                f"--remote-debugging-port={cdp_port}",
            ]
        )
        notes.append(
            f"CDP 引擎级时区/语言覆写已开启 (127.0.0.1:{cdp_port} -> {account.timezone} / {account.language}，零 Runtime.enable)"
        )

    cfg_extra = account.browser.get("extra_args") or []
    if isinstance(cfg_extra, list):
        cmd.extend(str(a) for a in cfg_extra)
    if extra_args:
        cmd.extend(extra_args)

    start_url = str(
        url_override if url_override is not None else (account.browser.get("start_url") or "https://claude.ai")
    ).strip()
    deferred_url: str | None = None
    launch_url = start_url
    if cdp_port and start_url and start_url.lower().startswith(("http://", "https://")):
        # 消除首屏时区竞态：先打开 about:blank，待 CDP 时区覆写确认生效后再自动跳转目标页
        deferred_url = start_url
        launch_url = "about:blank"
        notes.append(f"防首屏时区泄露：先以 about:blank 启动，CDP 覆写确认后自动跳转 {deferred_url}")

    if app_mode:
        # 独立 Web App 窗口：无地址栏、独立任务栏分组、原生 4K 渲染与低内存
        cmd.append(f"--app={launch_url or 'https://claude.ai'}")
    elif launch_url:
        cmd.append(launch_url)

    final_cmd, sb_active, sb_name, sb_notes = _apply_sandbox_wrapper(
        account,
        global_cfg,
        cmd,
        workspace_dir=None,
        dry_run=dry_run,
        other_account_ids=other_account_ids,
    )
    # WFP 沙盒已激活且走 socks5 远端解析时，省略 --host-resolver-rules，消除 Chrome 顶部“Stability and security will suffer”吓人黄/灰条
    if sb_active and global_cfg.browser_proxy_scheme == "socks5":
        final_cmd = [a for a in final_cmd if not a.startswith("--host-resolver-rules=")]
    notes.extend(sb_notes)

    return LaunchSpec(
        kind=f"{kind}_webapp" if app_mode else kind,
        command=final_cmd,
        env=_base_proxy_env(account),
        profile_dir=profile_dir,
        interactive=False,
        notes=tuple(notes),
        sandbox_active=sb_active,
        sandbox_name=sb_name,
        cdp_port=cdp_port,
        deferred_url=deferred_url,
    )


def build_claude_desktop_spec(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    extra_args: list[str] | None = None,
    dry_run: bool = False,
    other_account_ids: Iterable[str] | None = None,
) -> LaunchSpec:
    """构建隔离的 Windows 原生 Claude Desktop 启动命令（独立数据目录 + 独立代理端口）。"""
    if dry_run:
        try:
            exe = resolve_claude_desktop_bin(global_cfg)
        except LauncherError:
            exe = Path("[TARGET_PATH]/AnthropicClaude/claude.exe")
    else:
        exe = resolve_claude_desktop_bin(global_cfg)

    base_dir = (global_cfg.runtime_dir / "profiles" / account.account_id / "claude-desktop").resolve()
    user_data_dir = base_dir / "UserData"
    cache_dir = base_dir / "Cache"
    appdata_dir = base_dir / "AppData"
    webview2_dir = base_dir / "WebView2"

    if not dry_run:
        ensure_dir(user_data_dir)
        ensure_dir(cache_dir)
        ensure_dir(appdata_dir)
        ensure_dir(webview2_dir)

    cmd = [
        str(exe),
        f"--user-data-dir={user_data_dir}",
        f"--disk-cache-dir={cache_dir}",
        f"--proxy-server=http://127.0.0.1:{account.mihomo_port}",
        "--proxy-bypass-list=127.0.0.1;localhost",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
        f"--lang={account.language}",
    ]

    cfg_extra = account.claude_desktop.get("extra_args") or []
    if isinstance(cfg_extra, list):
        cmd.extend(str(a) for a in cfg_extra)
    if extra_args:
        cmd.extend(extra_args)

    env = _base_proxy_env(account)
    env["CLAUDE_CONFIG_DIR"] = str(user_data_dir)
    env["WEBVIEW2_USER_DATA_FOLDER"] = str(webview2_dir)
    if bool(account.claude_desktop.get("isolate_appdata", True)):
        env["APPDATA"] = str(appdata_dir)

    final_cmd, sb_active, sb_name, sb_notes = _apply_sandbox_wrapper(
        account,
        global_cfg,
        cmd,
        workspace_dir=None,
        dry_run=dry_run,
        other_account_ids=other_account_ids,
    )

    return LaunchSpec(
        kind="claude_desktop",
        command=final_cmd,
        env=env,
        profile_dir=base_dir,
        interactive=False,
        notes=tuple(sb_notes),
        sandbox_active=sb_active,
        sandbox_name=sb_name,
    )


def _resolve_workspace_dir(account: AccountConfig, workdir_override: str | None) -> tuple[Path, list[str]]:
    notes: list[str] = []
    raw = (workdir_override or str(account.claude_code.get("workspace_dir", ""))).strip()
    if not raw or "[TARGET_PATH]" in raw:
        fallback = Path.cwd().resolve()
        if raw and "[TARGET_PATH]" in raw:
            notes.append(f"workspace_dir 仍为占位符 ({raw})，本次默认挂载当前目录：{fallback}")
        return fallback, notes

    path = Path(os.path.expandvars(raw)).expanduser()
    if not path.is_absolute():
        path = (PROJECT_ROOT / path).resolve()
    return path, notes


def build_claude_code_native_spec(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workdir_override: str | None = None,
    extra_args: list[str] | None = None,
    dry_run: bool = False,
    other_account_ids: Iterable[str] | None = None,
) -> LaunchSpec:
    """构建 Windows 本机轻量隔离的 Claude Code CLI 启动命令（独立 CLAUDE_CONFIG_DIR + 强制代理端口）。"""
    claude_bin = shutil.which("claude.cmd") or shutil.which("claude.exe") or shutil.which("claude")
    if not dry_run and not claude_bin:
        raise LauncherError(
            "未在本机 PATH 中检测到 claude 命令，请先安装 @anthropic-ai/claude-code 或改用 Docker / WSL2 后端。"
        )

    workspace_dir, notes = _resolve_workspace_dir(account, workdir_override)
    if not dry_run and not workspace_dir.exists():
        raise LauncherError(f"工作目录不存在：{workspace_dir}")

    claude_cfg_dir = (
        global_cfg.runtime_dir / "profiles" / account.account_id / "claude-code-native"
    ).resolve()
    if not dry_run:
        ensure_dir(claude_cfg_dir)

    env = _base_proxy_env(account)
    env["CLAUDE_CONFIG_DIR"] = str(claude_cfg_dir)
    env["CLAUDE_ISO_ACCOUNT"] = account.account_id

    cmd = [claude_bin or "claude"]
    if extra_args:
        cmd.extend(extra_args)

    final_cmd, sb_active, sb_name, sb_notes = _apply_sandbox_wrapper(
        account,
        global_cfg,
        cmd,
        workspace_dir=workspace_dir,
        dry_run=dry_run,
        other_account_ids=other_account_ids,
    )

    return LaunchSpec(
        kind="claude_code_native",
        command=final_cmd,
        env=env,
        profile_dir=claude_cfg_dir,
        interactive=True,
        cwd=workspace_dir,
        notes=(*notes, f"本机轻量隔离工作目录：{workspace_dir}", *sb_notes),
        sandbox_active=sb_active,
        sandbox_name=sb_name,
    )


def build_claude_code_docker_spec(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workdir_override: str | None = None,
    extra_args: list[str] | None = None,
    dry_run: bool = False,
) -> LaunchSpec:
    """构建独立 Docker 容器内的 Claude Code 启动命令，强制走对应账号代理端口。"""
    docker_bin = shutil.which("docker") or "docker"
    if not dry_run and not shutil.which("docker"):
        raise LauncherError("未检测到 docker 命令，请先安装并启动 Docker Desktop。")

    workspace_dir, notes = _resolve_workspace_dir(account, workdir_override)
    if not dry_run and not workspace_dir.exists():
        raise LauncherError(f"挂载的工作目录不存在：{workspace_dir}")

    claude_home = (global_cfg.runtime_dir / "profiles" / account.account_id / "claude-code-home").resolve()
    if not dry_run:
        ensure_dir(claude_home)

    container_name = f"claude-iso-{account.account_id}"
    http_proxy = f"http://host.docker.internal:{account.mihomo_port}"
    socks_proxy = f"socks5h://host.docker.internal:{account.mihomo_port}"

    cmd = [
        docker_bin,
        "run",
        "--rm",
        "-it",
        "--name",
        container_name,
        "--hostname",
        f"claude-{account.account_id}",
        "--add-host",
        "host.docker.internal:host-gateway",
    ]
    if global_cfg.docker_block_direct_dns:
        cmd.extend(["--dns", "127.0.0.1"])

    env_pairs = [
        ("HTTP_PROXY", http_proxy),
        ("HTTPS_PROXY", http_proxy),
        ("ALL_PROXY", socks_proxy),
        ("http_proxy", http_proxy),
        ("https_proxy", http_proxy),
        ("all_proxy", socks_proxy),
        ("NO_PROXY", "localhost,127.0.0.1,host.docker.internal"),
        ("no_proxy", "localhost,127.0.0.1,host.docker.internal"),
        ("TZ", account.timezone),
        ("LANG", account.locale),
        ("LC_ALL", account.locale),
        ("CLAUDE_CONFIG_DIR", "/home/claude/.claude"),
    ]
    if account.strict_ip_lock and account.expected_exit_ips:
        env_pairs.append(("CLAUDE_ISO_EXPECTED_IP", account.expected_exit_ips[0]))
        env_pairs.append(("CLAUDE_ISO_EXPECTED_IPS", ",".join(account.expected_exit_ips)))

    for key, val in env_pairs:
        cmd.extend(["-e", f"{key}={val}"])

    cmd.extend(
        [
            "-v",
            f"{claude_home}:/home/claude/.claude",
            "-v",
            f"{workspace_dir}:/workspace",
            "-w",
            "/workspace",
            global_cfg.docker_image,
            "claude",
        ]
    )
    if extra_args:
        cmd.extend(extra_args)

    return LaunchSpec(
        kind="claude_code_docker",
        command=cmd,
        env=dict(os.environ),
        profile_dir=claude_home,
        interactive=True,
        container_name=container_name,
        notes=tuple(notes),
    )


def build_claude_code_wsl_spec(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    workdir_override: str | None = None,
    extra_args: list[str] | None = None,
    dry_run: bool = False,
) -> LaunchSpec:
    """构建独立 WSL2 发行版内的 Claude Code 启动命令（自动适配 mirrored/NAT 并防直连泄露）。"""
    wsl_bin = shutil.which("wsl.exe") or shutil.which("wsl") or "wsl.exe"
    if not dry_run and not (shutil.which("wsl.exe") or shutil.which("wsl")):
        raise LauncherError("未检测到 wsl.exe，请先启用 Windows WSL2。")

    distro = str(account.claude_code.get("wsl_distro") or f"claude-{account.account_id}").strip()
    net_mode = str(account.claude_code.get("wsl_network_mode", "auto")).strip().lower()
    if net_mode not in ("auto", "mirrored", "nat"):
        raise LauncherError(f"账号 {account.account_id} 的 wsl_network_mode 仅支持 auto/mirrored/nat。")

    port = account.mihomo_port
    notes: list[str] = []
    if net_mode == "nat" and not account.allow_wsl_lan:
        notes.append(
            f"提示：{account.account_id} 使用 WSL NAT 模式但 allow_wsl_lan=false，"
            "若连接代理失败请改为 allow_wsl_lan: true 或启用 WSL2 networkingMode=mirrored。"
        )

    if net_mode == "mirrored":
        host_detect = 'PROXY_HOST="127.0.0.1"'
    elif net_mode == "nat":
        host_detect = "PROXY_HOST=\"$(ip route show default | awk '{print $3; exit}')\""
    else:
        host_detect = (
            f'if timeout 1 bash -c "</dev/tcp/127.0.0.1/{port}" 2>/dev/null; then '
            'PROXY_HOST="127.0.0.1"; '
            'else PROXY_HOST="$(ip route show default | awk \'{print $3; exit}\')"; fi'
        )

    workdir_cmd = ""
    if workdir_override:
        quoted_win = shlex.quote(workdir_override)
        workdir_cmd = f'TARGET_DIR="$(wslpath -u {quoted_win} 2>/dev/null || echo {quoted_win})" && cd "$TARGET_DIR"; '
    else:
        wsl_wd = str(account.claude_code.get("wsl_workdir", "~")).strip()
        if wsl_wd and wsl_wd != "~":
            workdir_cmd = f"cd {shlex.quote(wsl_wd)}; "

    ip_guard = ""
    if account.strict_ip_lock and account.expected_exit_ips:
        expected_csv = ",".join(account.expected_exit_ips)
        expected_quoted = shlex.quote(f",{expected_csv},")
        ip_guard = (
            'ACTUAL_IP="$(curl -fsS --max-time 10 --proxy "$HTTPS_PROXY" '
            'https://www.cloudflare.com/cdn-cgi/trace | awk -F= \'$1=="ip"{print $2}\' | tr -d \'\\r\')"; '
            f'case {expected_quoted} in *,"$ACTUAL_IP",*) ;; *) '
            f'echo "[claude-iso] WSL2 出口 IP ($ACTUAL_IP) 与锁死 IP ({expected_csv}) 不一致，拒绝启动。" >&2; exit 4 ;; esac; '
        )

    claude_cmd = " ".join(["claude", *(shlex.quote(a) for a in (extra_args or []))])
    shell_script = (
        "set -e; "
        f"{host_detect}; "
        f'if [ -z "$PROXY_HOST" ] || ! timeout 2 bash -c "</dev/tcp/$PROXY_HOST/{port}" 2>/dev/null; then '
        f'echo "[claude-iso] WSL2 无法连接宿主机代理 $PROXY_HOST:{port}，拒绝启动（请检查 allow_wsl_lan 或 WSL mirrored 模式）。" >&2; '
        "exit 2; fi; "
        f'export HTTP_PROXY="http://$PROXY_HOST:{port}" HTTPS_PROXY="http://$PROXY_HOST:{port}" '
        f'ALL_PROXY="socks5h://$PROXY_HOST:{port}" http_proxy="http://$PROXY_HOST:{port}" '
        f'https_proxy="http://$PROXY_HOST:{port}" all_proxy="socks5h://$PROXY_HOST:{port}" '
        'NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost" '
        f"TZ={shlex.quote(account.timezone)} LANG={shlex.quote(account.locale)} "
        f"LC_ALL={shlex.quote(account.locale)} CLAUDE_CONFIG_DIR=\"$HOME/.claude\"; "
        f"{ip_guard}"
        f"{workdir_cmd}"
        f"exec {claude_cmd}"
    )

    cmd = [wsl_bin, "-d", distro, "--", "bash", "-lc", shell_script]
    return LaunchSpec(
        kind="claude_code_wsl",
        command=cmd,
        env=dict(os.environ),
        profile_dir=None,
        interactive=True,
        wsl_distro=distro,
        notes=tuple(notes),
    )


def execute_launch(
    account: AccountConfig,
    spec: LaunchSpec,
    state_store: StateStore,
    *,
    detach_cdp_guard: bool = False,
) -> dict[str, Any]:
    """执行启动规格并将进程/容器状态写入 StateStore。"""
    if spec.interactive:
        record = {
            "kind": spec.kind,
            "pid": None,
            "profile_dir": str(spec.profile_dir) if spec.profile_dir else None,
            "container_name": spec.container_name,
            "wsl_distro": spec.wsl_distro,
            "started_at": now_iso(),
        }
        state_store.add_app(account.account_id, record)
        try:
            res = subprocess.run(
                spec.command,
                env=spec.env,
                cwd=str(spec.cwd) if spec.cwd else None,
                check=False,
            )
            return {**record, "returncode": res.returncode}
        finally:
            state = state_store.load(account.account_id)
            state["apps"] = [
                a
                for a in state.get("apps", [])
                if not (
                    a.get("kind") == spec.kind
                    and a.get("started_at") == record["started_at"]
                )
            ]
            state_store.save(account.account_id, state)

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    is_sb_start = bool(
        spec.sandbox_active
        and spec.sandbox_name
        and spec.command
        and Path(spec.command[0]).name.lower() == "start.exe"
    )
    before_box_pids: set[int] = (
        set(list_sandboxie_box_pids(spec.sandbox_name, spec.command[0]) or ())  # type: ignore[arg-type]
        if is_sb_start
        else set()
    )

    cdp_guard_pid: int | None = None
    if spec.cdp_port:
        if detach_cdp_guard:
            cdp_guard_pid = start_detached_cdp_guard(
                account_id=account.account_id,
                cdp_port=spec.cdp_port,
                timezone=account.timezone,
                locale=account.language,
                deferred_url=spec.deferred_url,
            )
        else:
            start_cdp_timezone_guard(
                account_id=account.account_id,
                cdp_port=spec.cdp_port,
                timezone=account.timezone,
                locale=account.language,
                deferred_url=spec.deferred_url,
            )

    try:
        proc = subprocess.Popen(
            spec.command,
            env=spec.env,
            creationflags=creationflags,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        if spec.cdp_port:
            stop_cdp_timezone_guard(account.account_id)
            if cdp_guard_pid:
                terminate_pid(cdp_guard_pid, include_tree=True)
        raise

    sandbox_verified = False
    sandbox_pids: list[int] = []
    tracked_pid = proc.pid
    reused_existing = False
    if is_sb_start and spec.sandbox_name:
        if spec.kind in ("chrome", "chrome_webapp"):
            expected_names: tuple[str, ...] = ("chrome.exe",)
        elif spec.kind in ("edge", "edge_webapp"):
            expected_names = ("msedge.exe",)
        elif spec.kind == "claude_desktop":
            expected_names = ("claude.exe", "claude-desktop.exe")
        elif len(spec.command) >= 3:
            expected_names = (Path(spec.command[2]).name.lower(),)
        else:
            expected_names = ()

        containment = verify_box_process_containment(
            spec.sandbox_name,
            spec.command[0],
            timeout_sec=5.0,
            expected_exe_names=expected_names,
            before_pids=before_box_pids,
        )
        if not containment["verified"]:
            stop_cdp_timezone_guard(account.account_id)
            if cdp_guard_pid:
                terminate_pid(cdp_guard_pid, include_tree=True)
            terminate_pid(proc.pid, include_tree=True)
            if not before_box_pids:
                terminate_sandboxie_box(spec.sandbox_name, spec.command[0])
            raise LauncherError(
                f"启动后沙盒入笼核验失败：{containment['detail']}，已中止启动防裸奔。"
            )
        sandbox_verified = True
        matched_pids = list(containment.get("matched_pids") or [])
        sandbox_pids = matched_pids or list(containment["pids"])
        # 记录真实目标进程 PID（而非短命的 Start.exe 包装器 PID），防止 3s 后监管记录被误清理
        if sandbox_pids:
            tracked_pid = int(sandbox_pids[0])
        reused_existing = bool(containment.get("reused_existing", False))

    record = {
        "kind": spec.kind,
        "pid": tracked_pid,
        "launcher_pid": proc.pid,
        "profile_dir": str(spec.profile_dir) if spec.profile_dir else None,
        "container_name": spec.container_name,
        "wsl_distro": spec.wsl_distro,
        "sandbox_active": spec.sandbox_active,
        "sandbox_name": spec.sandbox_name,
        "sandbox_verified": sandbox_verified,
        "sandbox_pids": sandbox_pids,
        "reused_existing": reused_existing,
        "cdp_port": spec.cdp_port,
        "cdp_guard_pid": cdp_guard_pid,
        "started_at": now_iso(),
    }
    state_store.add_app(account.account_id, record)
    return record


def build_docker_image(global_cfg: GlobalConfig) -> int:
    """构建独立 Claude Code Docker 镜像。"""
    if not shutil.which("docker"):
        raise LauncherError("未检测到 docker 命令，请先安装并启动 Docker Desktop。")
    docker_ctx = PROJECT_ROOT / "docker" / "claude-code"
    if not (docker_ctx / "Dockerfile").is_file():
        raise LauncherError(f"未找到 Dockerfile：{docker_ctx / 'Dockerfile'}")
    res = subprocess.run(
        ["docker", "build", "-t", global_cfg.docker_image, str(docker_ctx)],
        check=False,
    )
    return res.returncode
