"""统一命令行入口（init / validate / mihomo / check / start / stop / status / monitor / build-docker）。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

import yaml

from . import __version__
from .cdp_guard import stop_cdp_timezone_guard
from .clash_import import discover_clash_verge_profiles, import_clash_node_to_account
from .config import AccountConfig, AppConfig, ConfigError, init_config_files, load_config
from .launchers import (
    build_browser_spec,
    build_claude_code_docker_spec,
    build_claude_code_native_spec,
    build_claude_code_wsl_spec,
    build_claude_desktop_spec,
    build_docker_image,
    execute_launch,
)
from .mihomo import build_mihomo_config, start_mihomo, stop_mihomo
from .monitor import (
    collect_all_audits,
    discover_account_pids,
    print_status_once,
    run_monitor_dashboard,
    snapshot_processes,
)
from .profile_ops import (
    archive_and_reset_account_profile,
    list_profile_archives,
    restore_profile_archive,
)
from .sandboxie import detect_sandboxie, ensure_sandboxie_box, render_sandboxie_section, terminate_sandboxie_box
from .utils import LauncherError, StateStore, is_windows_tz_matching, terminate_pid
from .verifier import EgressVerificationError, verify_account_egress


def _load_app_cfg(args: argparse.Namespace) -> AppConfig:
    cfg_path = Path(args.config).resolve() if getattr(args, "config", None) else None
    sec_path = Path(args.secrets).resolve() if getattr(args, "secrets", None) else None
    return load_config(config_path=cfg_path, secrets_path=sec_path)


def _select_accounts(app_cfg: AppConfig, account_id: str | None, all_flag: bool) -> list[AccountConfig]:
    if all_flag:
        return list(app_cfg.accounts.values())
    if not account_id:
        raise ConfigError("请指定账号名（例如 acc1）或传入 --all。")
    return [app_cfg.get_account(account_id)]


def _cmd_init(args: argparse.Namespace) -> int:
    actions = init_config_files(force=args.force)
    for line in actions:
        print(f"[init] {line}")
    print("[init] 下一步：编辑 config/secrets.env 填入真实节点与密码，并在 config/accounts.yaml 中核对预期出口 IP。")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    print(f"[OK] 配置结构与端口唯一性校验通过：{app_cfg.config_path}")
    print(f"     密钥文件：{app_cfg.secrets_path} | 账号总数：{len(app_cfg.accounts)}")
    for warn in app_cfg.warnings:
        print(warn)

    has_secret_gap = False
    for acc in app_cfg.accounts.values():
        status = "ENABLED" if acc.enabled else "DISABLED"
        print(
            f"  - {acc.account_id:<8} [{status:<8}] port={acc.mihomo_port} "
            f"exit_ip={acc.expected_exit_ip_display:<15} tz={acc.timezone} lang={acc.language}"
        )
        if acc.unresolved_vars:
            has_secret_gap = True
            print(f"    [WARN] 未定义密钥变量: {', '.join(acc.unresolved_vars)}")
        if acc.placeholder_fields:
            has_secret_gap = True
            print(f"    [WARN] 示例占位符未替换: {', '.join(acc.placeholder_fields)}")

    if has_secret_gap and args.strict:
        print("[FAIL] --strict 模式下检测到未就绪密钥或占位符。", file=sys.stderr)
        return 1
    return 0


def _cmd_mihomo(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    store = StateStore(app_cfg.global_cfg.runtime_dir)
    accounts = _select_accounts(app_cfg, args.account, args.all)

    for acc in accounts:
        if args.action == "render":
            cfg = build_mihomo_config(acc, app_cfg.global_cfg, controller_secret="<REDACTED_ON_RUNTIME>")
            print(f"# --- Mihomo 链式配置预览: {acc.account_id} ---")
            print(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True))
        elif args.action in ("start", "restart"):
            info = start_mihomo(acc, app_cfg.global_cfg, store, restart=(args.action == "restart"))
            print(
                f"[OK] Mihomo({acc.account_id}) 已就绪：PID={info['pid']} "
                f"mixed-port=127.0.0.1:{info['port']} log={info['log_path']}"
            )
        elif args.action == "stop":
            stopped = stop_mihomo(acc.account_id, store, purge_config=not args.keep_config)
            msg = "已停止并清理临时配置" if stopped else "未在运行（已同步清理状态）"
            print(f"[OK] Mihomo({acc.account_id}) {msg}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    store = StateStore(app_cfg.global_cfg.runtime_dir)
    accounts = _select_accounts(app_cfg, args.account, args.all)
    exit_code = 0

    for acc in accounts:
        if args.auto_start:
            start_mihomo(acc, app_cfg.global_cfg, store, restart=False)
        res = verify_account_egress(
            acc,
            app_cfg.global_cfg,
            state_store=store,
            include_purity=True,
            include_services=True,
        )
        tag = "[PASS]" if res.ok else "[BLOCK]"
        purity_txt = ""
        if res.purity:
            score_s = f"{res.purity.trust_score}/100" if res.purity.trust_score is not None else "-"
            grade_s = f"[{res.purity.grade}] " if res.purity.grade else ""
            dual_s = " [双ISP]" if res.purity.is_dual_isp else ""
            cons_s = f" 共识={res.purity.country_consensus}" if res.purity.country_consensus else ""
            purity_txt = f" | 纯净度={grade_s}{score_s}{dual_s} ({res.purity.ip_type}, {res.purity.org or '-'}{cons_s})"
        print(
            f"{tag} {acc.account_id} | 实际IP={res.actual_ip or '-'} | "
            f"期望IP={acc.expected_exit_ip_display} | loc={res.loc or '-'} | "
            f"colo={res.colo or '-'} | latency={res.latency_ms or '-'}ms{purity_txt} | {res.reason}"
        )
        if res.services:
            svc_parts = [
                f"{k}={'OK' if v.get('ok') else 'FAIL'}(HTTP {v.get('code')}, {v.get('ms')}ms)"
                for k, v in res.services.items()
            ]
            print(f"       [SVC] {' | '.join(svc_parts)}")
        if res.tz_warning:
            print(f"       [TIP] {res.tz_warning}")
        if not res.ok:
            exit_code = 2
    return exit_code


def _cmd_start(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    acc = app_cfg.get_account(args.account)
    store = StateStore(app_cfg.global_cfg.runtime_dir)

    if not acc.enabled and not args.dry_run:
        raise LauncherError(f"账号 {acc.account_id} 当前在配置中为 enabled: false，已拒绝启动。")

    extra_args = list(args.extra_args or [])
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]

    target = args.target.lower()
    specs = []
    if target in ("chrome", "edge", "browser", "webapp"):
        browser_kind = None if target in ("browser", "webapp") else target
        specs.append(
            build_browser_spec(
                acc,
                app_cfg.global_cfg,
                browser_kind=browser_kind,
                url_override=args.url,
                extra_args=extra_args,
                dry_run=args.dry_run,
                app_mode=(target == "webapp"),
                other_account_ids=list(app_cfg.accounts.keys()),
            )
        )
    elif target == "desktop":
        specs.append(
            build_claude_desktop_spec(
                acc,
                app_cfg.global_cfg,
                extra_args=extra_args,
                dry_run=args.dry_run,
                other_account_ids=list(app_cfg.accounts.keys()),
            )
        )
    elif target == "code":
        backend = (args.backend or str(acc.claude_code.get("backend", "docker"))).strip().lower()
        if backend == "native":
            specs.append(
                build_claude_code_native_spec(
                    acc,
                    app_cfg.global_cfg,
                    workdir_override=args.workdir,
                    extra_args=extra_args,
                    dry_run=args.dry_run,
                    other_account_ids=list(app_cfg.accounts.keys()),
                )
            )
        elif backend == "docker":
            specs.append(
                build_claude_code_docker_spec(
                    acc,
                    app_cfg.global_cfg,
                    workdir_override=args.workdir,
                    extra_args=extra_args,
                    dry_run=args.dry_run,
                )
            )
        elif backend == "wsl":
            specs.append(
                build_claude_code_wsl_spec(
                    acc,
                    app_cfg.global_cfg,
                    workdir_override=args.workdir,
                    extra_args=extra_args,
                    dry_run=args.dry_run,
                )
            )
        else:
            raise LauncherError(f"不支持的 Claude Code 后端：{backend}（仅支持 native / docker / wsl）")
    elif target == "all":
        specs.append(
            build_browser_spec(
                acc,
                app_cfg.global_cfg,
                url_override=args.url,
                dry_run=args.dry_run,
                app_mode=True,
                other_account_ids=list(app_cfg.accounts.keys()),
            )
        )
        specs.append(
            build_claude_desktop_spec(
                acc,
                app_cfg.global_cfg,
                dry_run=args.dry_run,
                other_account_ids=list(app_cfg.accounts.keys()),
            )
        )
    else:
        raise LauncherError(f"未知启动目标：{target}")

    if args.dry_run:
        print(f"[DRY-RUN] 账号={acc.account_id} | 代理端口=127.0.0.1:{acc.mihomo_port} | 期望IP={acc.expected_exit_ip_display}")
        for spec in specs:
            print(f"  -> target={spec.kind}")
            print(f"     cmd={spec.command}")
            if spec.profile_dir:
                print(f"     profile_dir={spec.profile_dir}")
            for note in spec.notes:
                print(f"     [NOTE] {note}")
        return 0

    # 第 0 步：Claude Desktop 本机系统时区硬门禁（与 GUI 保持一致，防止跨时区裸奔）
    if target in ("desktop", "all") and not getattr(args, "force_skip_tz_check", False):
        tz_chk = is_windows_tz_matching(acc.timezone)
        if not tz_chk["ok"]:
            raise LauncherError(
                f"本机系统时区 ({tz_chk['current_iana'] or tz_chk['current_win_tz']}) "
                f"与目标时区 {acc.timezone} 不一致，拒绝启动 Claude Desktop"
                "（请先对齐系统时区，或仅在排查时使用 --force-skip-tz-check）。"
            )

    # 第 1 步：确保账号独立 Mihomo 链式代理已就绪
    mihomo_info = start_mihomo(acc, app_cfg.global_cfg, store, restart=False)
    print(f"[1/3] Mihomo({acc.account_id}) 就绪：127.0.0.1:{mihomo_info['port']} (PID {mihomo_info['pid']})")

    # 第 2 步：启动前强制 Cloudflare Trace 出口 IP 锁校验
    check_res = verify_account_egress(
        acc,
        app_cfg.global_cfg,
        state_store=store,
        force_skip_lock=args.force_skip_ip_check,
    )
    if check_res.tz_warning:
        print(f"[TIP] {check_res.tz_warning}")
    if not check_res.ok:
        raise EgressVerificationError(
            f"启动前防漏自检未通过，已拒绝启动 {acc.account_id}/{target}：{check_res.reason}"
        )
    print(
        f"[2/3] 出口 IP 校验通过：IP={check_res.actual_ip} "
        f"loc={check_res.loc or '-'} colo={check_res.colo or '-'} ({check_res.latency_ms}ms)"
    )

    # 第 3 步：拉起隔离应用（CLI 退出后仍通过独立后台守护维持 CDP 时区覆写）
    exit_code = 0
    for spec in specs:
        for note in spec.notes:
            print(f"[NOTE] {note}")
        rec = execute_launch(acc, spec, store, detach_cdp_guard=True)
        if spec.interactive:
            exit_code = int(rec.get("returncode", 0))
            print(f"[3/3] 交互会话结束：{spec.kind} (exit={exit_code})")
        else:
            guard_note = f" | cdp_guard_pid={rec['cdp_guard_pid']}" if rec.get("cdp_guard_pid") else ""
            print(f"[3/3] 已启动隔离环境：{spec.kind} (PID {rec['pid']}) | profile={spec.profile_dir}{guard_note}")
    return exit_code


def _cmd_stop(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    store = StateStore(app_cfg.global_cfg.runtime_dir)
    accounts = _select_accounts(app_cfg, args.account, args.all)
    procs = snapshot_processes()

    for acc in accounts:
        stop_cdp_timezone_guard(acc.account_id)
        state = store.load(acc.account_id)
        for app_rec in state.get("apps") or []:
            if isinstance(app_rec, dict) and app_rec.get("cdp_guard_pid"):
                terminate_pid(int(app_rec["cdp_guard_pid"]), include_tree=True)
        _, app_pids = discover_account_pids(acc, app_cfg.global_cfg, state, procs)
        killed_apps = 0
        for pid in sorted(app_pids):
            if terminate_pid(pid, include_tree=True):
                killed_apps += 1
        sb = detect_sandboxie(app_cfg.global_cfg)
        if sb["installed"] and sb["start_exe"]:
            terminate_sandboxie_box(acc.sandbox_name or f"ClaudeIso_{acc.account_id}", sb["start_exe"])
        state["apps"] = []
        store.save(acc.account_id, state)

        mihomo_msg = "保留运行"
        if not args.keep_mihomo:
            stopped = stop_mihomo(acc.account_id, store, purge_config=True)
            mihomo_msg = "已停止" if stopped else "未运行"

        print(f"[stop] {acc.account_id}: 清理应用进程 {killed_apps} 个 | Mihomo {mihomo_msg}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    store = StateStore(app_cfg.global_cfg.runtime_dir)
    return print_status_once(app_cfg, store, verify_ip=args.verify_ip)


def _cmd_monitor(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    store = StateStore(app_cfg.global_cfg.runtime_dir)
    return run_monitor_dashboard(
        app_cfg,
        store,
        interval=args.interval,
        verify_ip_every=args.verify_ip_every,
        once=args.once,
        kill_switch=args.kill_switch,
    )


def _cmd_import_clash(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    base_dir = Path(args.clash_dir).resolve() if args.clash_dir else None
    if args.list or not (args.account and args.profile_file and args.index is not None):
        res = discover_clash_verge_profiles(base_dir=base_dir)
        if not res["found"]:
            print(f"[INFO] 未检测到 Clash Verge 配置目录：{res['dir']}")
            return 1
        print(f"[OK] Clash Verge 目录：{res['dir']} | 订阅数：{len(res['profiles'])} | 节点数：{len(res['nodes'])}")
        for n in res["nodes"]:
            flags = []
            if n["tls"]:
                flags.append("TLS")
            if n["has_plugin"]:
                flags.append("Plugin")
            if n["can_exit"]:
                flags.append("可作Exit")
            flag_txt = f" ({','.join(flags)})" if flags else ""
            print(
                f"  [{n['profile_file']} #{n['index']:>3}] {n['type']:<9} {n['name']} "
                f"| {n['server_hint']}:{n['port']}{flag_txt} | {n['profile_name']}"
            )
        return 0

    imported = import_clash_node_to_account(
        config_path=app_cfg.config_path,
        secrets_path=app_cfg.secrets_path,
        account_id=args.account,
        profile_file=args.profile_file,
        node_index=args.index,
        role=args.role,
        base_dir=base_dir,
    )
    print(
        f"[OK] 已脱敏导入节点「{imported['node_name']}」({imported['type']}) -> "
        f"{imported['account_id']}.{imported['role']} | secrets 变量: {', '.join(imported['secret_keys'])}"
    )
    return 0


def _cmd_sandbox_config(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    acc = app_cfg.get_account(args.account)
    all_ids = list(app_cfg.accounts.keys())
    if args.apply:
        res = ensure_sandboxie_box(acc, app_cfg.global_cfg, apply_live=True, other_account_ids=all_ids)
        print(f"[{'OK' if res['applied'] else 'TIP'}] {res['detail']}")
        print(f"片段路径：{res['snippet_path']}")
    else:
        print(render_sandboxie_section(acc, app_cfg.global_cfg, other_account_ids=all_ids))
    return 0


def _cmd_reset_profile(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    acc = app_cfg.get_account(args.account)
    store = StateStore(app_cfg.global_cfg.runtime_dir)

    if args.list_archives:
        archives = list_profile_archives(acc.account_id, app_cfg.global_cfg)
        if not archives:
            print(f"[INFO] 账号 {acc.account_id} 暂无历史归档备份。")
            return 0
        for item in archives:
            print(f"  - {item['name']} ({item['size_bytes']} bytes, {item['modified_at']})")
        return 0

    if args.restore:
        res = restore_profile_archive(acc, app_cfg.global_cfg, store, args.restore)
        print(f"[OK] 已从归档 {res['archive_name']} 恢复 {res['restored_files']} 个文件 -> {res['profile_dir']}")
        return 0

    if not args.yes:
        raise LauncherError("该操作将停止账号应用、打包归档并清空当前 Profile，请加 --yes 确认执行。")

    res = archive_and_reset_account_profile(acc, app_cfg.global_cfg, store, wipe_sandbox=not args.keep_sandbox)
    print(
        f"[OK] 账号 {acc.account_id} 洗白重置完成 | 已归档 {res['files_archived']} 个文件"
        + (f" ({res['archive_path']})" if res["archive_path"] else "")
    )
    return 0


def _cmd_build_docker(args: argparse.Namespace) -> int:
    app_cfg = _load_app_cfg(args)
    code = build_docker_image(app_cfg.global_cfg)
    if code == 0:
        print(f"[OK] Docker 镜像构建完成：{app_cfg.global_cfg.docker_image}")
    return code


def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    cfg_path = Path(args.config).resolve() if getattr(args, "config", None) else None
    sec_path = Path(args.secrets).resolve() if getattr(args, "secrets", None) else None
    return launch_gui(config_path=cfg_path, secrets_path=sec_path)


def _cmd_update(args: argparse.Namespace) -> int:
    from .updater import check_for_updates, perform_one_click_update

    if getattr(args, "check", False):
        info = check_for_updates()
        print(f"[INFO] 仓库：{info['repo']} | 模式：{info['mode']}")
        print(f"[INFO] {info['message']}")
        return 0
    res = perform_one_click_update(allow_pip_sync=not getattr(args, "no_pip", False))
    print(f"[{'PASS' if res['updated'] else 'INFO'}] {res['message']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claude-iso",
        description="Windows 本地开源多账号 Claude 隔离启动器（Mihomo 链式代理 + 防漏巡检）",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", help="自定义 accounts.yaml 路径")
    parser.add_argument("--secrets", help="自定义 secrets.env 路径")

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="从模板初始化 config/accounts.yaml 与 config/secrets.env")
    p_init.add_argument("--force", action="store_true", help="覆盖已存在的本地配置与密钥文件")
    p_init.set_defaults(func=_cmd_init)

    p_val = sub.add_parser("validate", help="校验配置文件、端口唯一性与密钥模板分离")
    p_val.add_argument("--strict", action="store_true", help="存在未填充密钥或占位符时返回非零退出码")
    p_val.set_defaults(func=_cmd_validate)

    p_mihomo = sub.add_parser("mihomo", help="独立管理账号 Mihomo 链式代理实例")
    p_mihomo.add_argument("action", choices=["start", "stop", "restart", "render"])
    p_mihomo.add_argument("account", nargs="?", help="账号名（如 acc1）")
    p_mihomo.add_argument("--all", action="store_true", help="操作全部账号")
    p_mihomo.add_argument("--keep-config", action="store_true", help="stop 时保留 runtime 临时 config.yaml")
    p_mihomo.set_defaults(func=_cmd_mihomo)

    p_check = sub.add_parser("check", help="执行 Cloudflare Trace 出口 IP 锁死自检")
    p_check.add_argument("account", nargs="?", help="账号名（如 acc1）")
    p_check.add_argument("--all", action="store_true", help="检测全部账号")
    p_check.add_argument("--auto-start", action="store_true", help="若 Mihomo 未运行则自动启动后检测")
    p_check.set_defaults(func=_cmd_check)

    p_start = sub.add_parser("start", help="按账号一键启动隔离环境（自动校验出口 IP）")
    p_start.add_argument("account", help="账号名（如 acc1）")
    p_start.add_argument(
        "target",
        choices=["webapp", "chrome", "edge", "browser", "desktop", "code", "all"],
        help="启动目标：webapp/chrome/edge/browser/desktop/code/all",
    )
    p_start.add_argument(
        "--backend",
        choices=["native", "docker", "wsl"],
        help="Claude Code 运行后端（覆盖配置）",
    )
    p_start.add_argument("--workdir", help="Claude Code 挂载/进入的项目目录")
    p_start.add_argument("--url", help="浏览器初始打开 URL")
    p_start.add_argument("--dry-run", action="store_true", help="仅打印生成的启动命令与隔离参数，不实际执行")
    p_start.add_argument(
        "--force-skip-ip-check",
        action="store_true",
        help="仅用于排查：出口 IP 不匹配时仍放行（不推荐）",
    )
    p_start.add_argument(
        "--force-skip-tz-check",
        action="store_true",
        help="仅用于排查：跳过 Claude Desktop 启动前本机系统时区门禁（不推荐）",
    )
    p_start.set_defaults(func=_cmd_start)

    p_stop = sub.add_parser("stop", help="停止账号隔离应用及对应 Mihomo 实例")
    p_stop.add_argument("account", nargs="?", help="账号名（如 acc1）")
    p_stop.add_argument("--all", action="store_true", help="停止全部账号")
    p_stop.add_argument("--keep-mihomo", action="store_true", help="仅关闭应用，保留 Mihomo 实例")
    p_stop.set_defaults(func=_cmd_stop)

    p_status = sub.add_parser("status", help="输出单次多账号状态与 netstat 防漏巡检面板")
    p_status.add_argument("--verify-ip", action="store_true", help="顺便刷新运行中 Mihomo 的 Cloudflare Trace IP")
    p_status.set_defaults(func=_cmd_status)

    p_mon = sub.add_parser("monitor", help="启动实时终端仪表盘，持续巡检 TCP/UDP 公网泄露")
    p_mon.add_argument("--interval", type=int, default=3, help="刷新间隔秒数（默认 3）")
    p_mon.add_argument(
        "--verify-ip-every",
        type=int,
        default=0,
        help="每隔 N 秒通过 Cloudflare Trace 复核一次出口 IP（0 表示仅查 netstat）",
    )
    p_mon.add_argument("--once", action="store_true", help="仅执行一次巡检并退出（发现严重泄露返回 2）")
    p_mon.add_argument("--kill-switch", action="store_true", help="发现严重泄露或 IP 漂移时自动触发熔断")
    p_mon.set_defaults(func=_cmd_monitor)

    p_import = sub.add_parser("import-clash", help="发现并脱敏导入本机 Clash Verge Rev 节点")
    p_import.add_argument("--list", action="store_true", help="列出本机 Clash Verge 所有可用节点（严格脱敏）")
    p_import.add_argument("--account", help="目标账号 ID（如 acc1）")
    p_import.add_argument("--profile-file", help="Clash Verge profile 文件名（如 RpTBIMtLNWco.yaml）")
    p_import.add_argument("--index", type=int, help="节点索引号")
    p_import.add_argument("--role", choices=["relay", "fallback", "exit"], default="relay", help="导入用途")
    p_import.add_argument("--clash-dir", help="自定义 Clash Verge 目录路径")
    p_import.set_defaults(func=_cmd_import_clash)

    p_sb = sub.add_parser("sandbox-config", help="输出或实时应用账号的 Sandboxie-Plus WFP 硬隔离配置")
    p_sb.add_argument("account", help="账号名（如 acc1）")
    p_sb.add_argument("--apply", action="store_true", help="通过 SbieIni.exe 自动写入并重载沙盒")
    p_sb.set_defaults(func=_cmd_sandbox_config)

    p_reset = sub.add_parser("reset-profile", help="一键洗白换机（自动 zip 归档原 Profile 后重置目录）")
    p_reset.add_argument("account", help="账号名（如 acc1）")
    p_reset.add_argument("--yes", action="store_true", help="确认执行洗白重置")
    p_reset.add_argument("--keep-sandbox", action="store_true", help="保留 Sandboxie 虚拟目录不清理")
    p_reset.add_argument("--list-archives", action="store_true", help="列出该账号历史归档备份")
    p_reset.add_argument("--restore", help="从指定归档 zip 文件名回滚恢复")
    p_reset.set_defaults(func=_cmd_reset_profile)

    p_build = sub.add_parser("build-docker", help="构建独立的 Claude Code Docker 隔离镜像")
    p_build.set_defaults(func=_cmd_build_docker)

    p_gui = sub.add_parser("gui", help="打开 Windows 桌面图形客户端")
    p_gui.set_defaults(func=_cmd_gui)

    p_upd = sub.add_parser("update", help="检查并一键更新到 GitHub 最新版本（自动保留本地配置与密钥）")
    p_upd.add_argument("--check", action="store_true", help="仅检查是否有更新，不执行拉取")
    p_upd.add_argument("--no-pip", action="store_true", help="跳过 requirements.txt 依赖同步")
    p_upd.set_defaults(func=_cmd_update)

    return parser


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """解析 CLI 参数，支持使用 `--` 将后续参数原样透传给目标应用。"""
    raw = list(sys.argv[1:] if argv is None else argv)
    passthrough: list[str] = []
    if "--" in raw:
        idx = raw.index("--")
        passthrough = raw[idx + 1 :]
        raw = raw[:idx]
    args = build_parser().parse_args(raw)
    args.extra_args = passthrough
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_cli_args(argv)
    try:
        return int(args.func(args))
    except LauncherError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[INFO] 已中断。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
