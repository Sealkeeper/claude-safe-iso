"""账号 Profile 一键洗白换机、自动 zip 归档备份与安全回滚。"""

from __future__ import annotations

import shutil
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from .cdp_guard import stop_cdp_timezone_guard
from .config import AccountConfig, ConfigError, GlobalConfig
from .mihomo import stop_mihomo
from .sandboxie import delete_sandboxie_box_contents, detect_sandboxie, terminate_sandboxie_box
from .utils import StateStore, ensure_dir, terminate_pid


def _stop_account_before_profile_op(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state_store: StateStore,
) -> None:
    from .monitor import discover_account_pids, snapshot_processes

    stop_cdp_timezone_guard(account.account_id)
    procs = snapshot_processes()
    state = state_store.load(account.account_id)
    _, app_pids = discover_account_pids(account, global_cfg, state, procs)
    for pid in sorted(app_pids):
        terminate_pid(pid, include_tree=True)

    sb_info = detect_sandboxie(global_cfg)
    if sb_info["installed"] and sb_info["start_exe"]:
        terminate_sandboxie_box(account.sandbox_name or f"ClaudeIso_{account.account_id}", sb_info["start_exe"])

    state["apps"] = []
    state_store.save(account.account_id, state)
    stop_mihomo(account.account_id, state_store, purge_config=True)


def archive_and_reset_account_profile(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state_store: StateStore,
    wipe_sandbox: bool = True,
) -> dict[str, Any]:
    """停止目标账号隔离环境、将现有 Profile 自动打包 zip 归档并重建干净目录。"""
    _stop_account_before_profile_op(account, global_cfg, state_store)

    profile_dir = (global_cfg.runtime_dir / "profiles" / account.account_id).resolve()
    archives_dir = ensure_dir(global_cfg.runtime_dir / "archives")
    archive_path: Path | None = None
    files_archived = 0

    if profile_dir.exists():
        all_files = [p for p in profile_dir.rglob("*") if p.is_file()]
        if all_files:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            archive_path = archives_dir / f"{account.account_id}-{stamp}.zip"
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for fp in all_files:
                    rel = fp.relative_to(profile_dir)
                    zf.write(fp, arcname=str(rel))
                    files_archived += 1
        shutil.rmtree(profile_dir, ignore_errors=False)

    ensure_dir(profile_dir)

    sandbox_wiped = False
    if wipe_sandbox:
        sb_info = detect_sandboxie(global_cfg)
        if sb_info["installed"] and sb_info["start_exe"]:
            sandbox_wiped = delete_sandboxie_box_contents(
                account.sandbox_name or f"ClaudeIso_{account.account_id}",
                sb_info["start_exe"],
            )

    state = state_store.load(account.account_id)
    state["last_check"] = None
    state["apps"] = []
    state_store.save(account.account_id, state)

    return {
        "account_id": account.account_id,
        "archive_path": str(archive_path) if archive_path else None,
        "files_archived": files_archived,
        "sandbox_wiped": sandbox_wiped,
        "profile_dir": str(profile_dir),
    }


def list_profile_archives(account_id: str, global_cfg: GlobalConfig) -> list[dict[str, Any]]:
    """列出指定账号的 Profile 归档备份，按修改时间倒序返回。"""
    archives_dir = global_cfg.runtime_dir / "archives"
    if not archives_dir.is_dir():
        return []
    prefix = f"{account_id}-"
    items: list[dict[str, Any]] = []
    for zpath in sorted(
        (p for p in archives_dir.glob(f"{prefix}*.zip") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ):
        stat = zpath.stat()
        items.append(
            {
                "name": zpath.name,
                "path": str(zpath),
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            }
        )
    return items


def restore_profile_archive(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state_store: StateStore,
    archive_name: str,
) -> dict[str, Any]:
    """安全校验归档路径并将备份恢复到 runtime/profiles/<acc>。"""
    archives_dir = (global_cfg.runtime_dir / "archives").resolve()
    target_zip = (archives_dir / Path(archive_name).name).resolve()
    if target_zip.parent != archives_dir or not target_zip.is_file():
        raise ConfigError(f"未找到指定归档备份：{archive_name}")
    if not target_zip.name.startswith(f"{account.account_id}-"):
        raise ConfigError(f"归档 {archive_name} 不属于账号 {account.account_id}")

    _stop_account_before_profile_op(account, global_cfg, state_store)

    profile_dir = (global_cfg.runtime_dir / "profiles" / account.account_id).resolve()
    if profile_dir.exists():
        shutil.rmtree(profile_dir, ignore_errors=False)
    ensure_dir(profile_dir)

    restored_files = 0
    with zipfile.ZipFile(target_zip, "r") as zf:
        for member in zf.infolist():
            dest = (profile_dir / member.filename).resolve()
            if dest != profile_dir and profile_dir not in dest.parents:
                raise ConfigError(f"检测到非法归档路径（已拦截目录穿越）：{member.filename}")
            if member.is_dir():
                ensure_dir(dest)
                continue
            ensure_dir(dest.parent)
            with zf.open(member, "r") as src_fp, dest.open("wb") as dst_fp:
                shutil.copyfileobj(src_fp, dst_fp)
            restored_files += 1

    return {
        "account_id": account.account_id,
        "archive_name": target_zip.name,
        "restored_files": restored_files,
        "profile_dir": str(profile_dir),
    }
