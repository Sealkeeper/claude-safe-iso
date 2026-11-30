"""一键检查更新与安全升级器（兼容 Git 仓库与 GitHub ZIP 解压安装，100% 保留本地 config/ 与 runtime/）。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .utils import PROJECT_ROOT, LauncherError, detect_local_system_proxy, ensure_dir

DEFAULT_GITHUB_REPO = "Sealkeeper/claude-safe-iso"

# ZIP 覆盖升级时严格保护的用户本地路径（绝不覆盖）
PROTECTED_TOP_DIRS = {"runtime", "bin", ".git", ".venv", "venv", "__pycache__"}
PROTECTED_REL_PATHS = {
    "config/accounts.yaml",
    "config/secrets.env",
}


def parse_semver(version_str: str) -> tuple[int, int, int]:
    """将 v1.2.3 / 1.2.3-rc1 解析为可比较的三元组。"""
    cleaned = (version_str or "").strip().lstrip("vV")
    nums = re.findall(r"\d+", cleaned)
    parts = [int(x) for x in nums[:3]]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def read_disk_version(base_dir: Path | None = None) -> str:
    """直接从磁盘读取 claude_iso/__init__.py 中的 __version__（更新后无需重启即可读到新版本号）。"""
    root = (base_dir or PROJECT_ROOT).resolve()
    init_file = root / "claude_iso" / "__init__.py"
    if init_file.is_file():
        m = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', init_file.read_text(encoding="utf-8", errors="replace"))
        if m:
            return m.group(1).strip()
    return __version__


def _run_git(root: Path, args: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    return subprocess.run(
        ["git", *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
        creationflags=creationflags,
    )


def detect_github_repo(base_dir: Path | None = None) -> str:
    """从 git origin 识别 GitHub 仓库 owner/repo，默认回落 Sealkeeper/claude-safe-iso。"""
    root = (base_dir or PROJECT_ROOT).resolve()
    if (root / ".git").exists() and shutil.which("git"):
        res = _run_git(root, ["remote", "get-url", "origin"], timeout=4.0)
        url = (res.stdout or "").strip()
        m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", url)
        if m:
            return m.group(1)
    return DEFAULT_GITHUB_REPO


def _http_open(url: str, timeout: float = 10.0) -> bytes:
    """请求 GitHub API / 归档包，自动兼容 Windows 系统代理与本地 Clash 端口。"""
    headers = {
        "User-Agent": f"claude-safe-iso/{__version__}",
        "Accept": "application/vnd.github+json",
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception as first_exc:
        lp = detect_local_system_proxy()
        if lp.get("ok") and lp.get("reachable"):
            proxy_url = f"http://{lp['host']}:{lp['port']}"
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
            )
            with opener.open(req, timeout=timeout) as resp:
                return resp.read()
        raise first_exc


def fetch_github_latest_info(repo: str, timeout_sec: float = 8.0) -> dict[str, Any]:
    """查询 GitHub 最新 Release / Tag / Main 提交摘要。"""
    rel_url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        data = json.loads(_http_open(rel_url, timeout=timeout_sec).decode("utf-8", errors="replace"))
        if isinstance(data, dict) and data.get("tag_name"):
            return {
                "latest_version": str(data["tag_name"]).lstrip("vV"),
                "tag_name": str(data["tag_name"]),
                "release_url": str(data.get("html_url") or f"https://github.com/{repo}/releases"),
                "release_notes": str(data.get("body") or "")[:600],
                "download_url": str(
                    data.get("zipball_url") or f"https://github.com/{repo}/archive/refs/heads/main.zip"
                ),
            }
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    except Exception:
        pass

    tags_url = f"https://api.github.com/repos/{repo}/tags?per_page=1"
    try:
        tags = json.loads(_http_open(tags_url, timeout=timeout_sec).decode("utf-8", errors="replace"))
        if isinstance(tags, list) and tags and isinstance(tags[0], dict):
            tag = str(tags[0].get("name") or "")
            sha = str((tags[0].get("commit") or {}).get("sha") or "")[:7]
            return {
                "latest_version": tag.lstrip("vV"),
                "tag_name": tag,
                "latest_commit": sha,
                "release_url": f"https://github.com/{repo}/releases/tag/{tag}",
                "release_notes": "",
                "download_url": f"https://github.com/{repo}/archive/refs/tags/{tag}.zip",
            }
    except Exception:
        pass

    commit_url = f"https://api.github.com/repos/{repo}/commits/main"
    cdata = json.loads(_http_open(commit_url, timeout=timeout_sec).decode("utf-8", errors="replace"))
    sha = str(cdata.get("sha") or "")[:7]
    msg = str((cdata.get("commit") or {}).get("message") or "").splitlines()[0]
    return {
        "latest_version": read_disk_version(),
        "tag_name": "",
        "latest_commit": sha,
        "release_url": f"https://github.com/{repo}/commits/main",
        "release_notes": msg,
        "download_url": f"https://github.com/{repo}/archive/refs/heads/main.zip",
    }


def check_for_updates(
    base_dir: Path | None = None,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """检查 GitHub 是否有新版本或新提交（支持 Git 与 ZIP 双模式）。"""
    root = (base_dir or PROJECT_ROOT).resolve()
    repo = detect_github_repo(root)
    is_git = (root / ".git").exists() and bool(shutil.which("git"))
    mode = "git" if is_git else "archive"
    cur_ver = read_disk_version(root)

    cur_commit = ""
    branch = "main"
    local_dirty = False
    behind_commits = 0
    latest_commit = ""
    git_fetch_err = ""

    if is_git:
        cur_commit = (_run_git(root, ["rev-parse", "--short", "HEAD"]).stdout or "").strip()
        br = (_run_git(root, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout or "").strip()
        if br and br != "HEAD":
            branch = br
        status_out = (_run_git(root, ["status", "--porcelain", "--untracked-files=no"]).stdout or "").strip()
        local_dirty = bool(status_out)
        fetch_res = _run_git(root, ["fetch", "--tags", "origin", branch], timeout=max(timeout_sec, 10.0))
        if fetch_res.returncode == 0:
            cnt_res = _run_git(root, ["rev-list", "--count", f"HEAD..origin/{branch}"])
            if cnt_res.returncode == 0 and (cnt_res.stdout or "").strip().isdigit():
                behind_commits = int(cnt_res.stdout.strip())
            latest_commit = (_run_git(root, ["rev-parse", "--short", f"origin/{branch}"]).stdout or "").strip()
        else:
            git_fetch_err = (fetch_res.stderr or fetch_res.stdout or "").strip()

    gh_info: dict[str, Any] = {}
    gh_err = ""
    try:
        gh_info = fetch_github_latest_info(repo, timeout_sec=timeout_sec)
    except Exception as exc:  # noqa: BLE001
        gh_err = str(exc)

    if not gh_info and git_fetch_err:
        raise LauncherError(f"检查更新失败（无法连接 GitHub）：{gh_err or git_fetch_err}")

    latest_ver = str(gh_info.get("latest_version") or cur_ver)
    latest_commit = latest_commit or str(gh_info.get("latest_commit") or "")
    ver_newer = parse_semver(latest_ver) > parse_semver(cur_ver)
    has_update = bool(ver_newer or behind_commits > 0)

    if ver_newer:
        msg = f"发现新版本 v{latest_ver}（当前 v{cur_ver}）"
    elif behind_commits > 0:
        msg = f"远程分支 origin/{branch} 有 {behind_commits} 个新提交可更新（当前 {cur_commit} → {latest_commit}）"
    elif local_dirty:
        msg = f"当前已是远程最新 (v{cur_ver})，检测到本地有未提交源码修改"
    else:
        msg = f"当前已是最新版本 v{cur_ver}" + (f" ({cur_commit})" if cur_commit else "")

    return {
        "ok": True,
        "mode": mode,
        "repo": repo,
        "branch": branch,
        "current_version": cur_ver,
        "current_commit": cur_commit,
        "latest_version": latest_ver,
        "latest_commit": latest_commit,
        "has_update": has_update,
        "behind_commits": behind_commits,
        "local_dirty": local_dirty,
        "release_url": gh_info.get("release_url") or f"https://github.com/{repo}",
        "release_notes": gh_info.get("release_notes") or "",
        "download_url": gh_info.get("download_url") or f"https://github.com/{repo}/archive/refs/heads/{branch}.zip",
        "message": msg,
    }


def _file_sha256(path: Path) -> str:
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sync_pip_requirements(root: Path) -> bool:
    req_file = root / "requirements.txt"
    if not req_file.is_file():
        return False
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    res = subprocess.run(
        [sys.executable, "-m", "pip", "install", "-r", str(req_file), "--quiet"],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=180,
        creationflags=creationflags,
    )
    if res.returncode != 0:
        raise LauncherError(f"代码已更新，但同步依赖失败：{(res.stderr or res.stdout).strip()[:300]}")
    return True


def _apply_archive_overlay(root: Path, zip_bytes: bytes) -> tuple[int, str]:
    """先完整校验并暂存解压 GitHub ZIP 包，确认无损坏后再覆盖项目目录（严格保留本地 config/runtime/bin，失败自动回滚）。"""
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = ensure_dir(root / "runtime" / "archives")
    backup_zip = backup_dir / f"update-backup-{ts}.zip"

    # 1) 先把 ZIP 完整校验并解压到临时 staging 目录，ZIP 损坏时绝不触碰现有代码
    staged_files: list[tuple[str, bytes]] = []
    with tempfile.TemporaryDirectory() as td:
        tmp_zip = Path(td) / "release.zip"
        tmp_zip.write_bytes(zip_bytes)
        try:
            with zipfile.ZipFile(tmp_zip, "r") as zf:
                bad_member = zf.testzip()
                if bad_member is not None:
                    raise LauncherError(f"更新归档包已损坏（校验失败：{bad_member}），已取消升级。")
                names = [n for n in zf.namelist() if n and not n.endswith("/")]
                top_prefix = names[0].split("/", 1)[0] + "/" if names and "/" in names[0] else ""
                for member in names:
                    rel = member[len(top_prefix) :] if top_prefix and member.startswith(top_prefix) else member
                    rel_norm = rel.replace("\\", "/").lstrip("/")
                    if not rel_norm or ".." in Path(rel_norm).parts:
                        continue
                    top_dir = rel_norm.split("/", 1)[0]
                    if top_dir in PROTECTED_TOP_DIRS or rel_norm in PROTECTED_REL_PATHS:
                        continue
                    dst = (root / rel_norm).resolve()
                    if root not in dst.parents and dst != root:
                        continue
                    staged_files.append((rel_norm, zf.read(member)))
        except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, OSError) as exc:
            if isinstance(exc, LauncherError):
                raise
            raise LauncherError(f"更新包无法解析或已损坏，已中止覆盖：{exc}") from exc

    if not staged_files:
        raise LauncherError("更新归档包中未找到可覆盖的有效源码文件。")

    # 2) 备份当前源码，便于写入失败时一键回滚
    with zipfile.ZipFile(backup_zip, "w", compression=zipfile.ZIP_DEFLATED) as bzf:
        for rel_target in ("claude_iso", "claude-iso.py", "claude-iso-gui.py", "requirements.txt"):
            p = root / rel_target
            if p.is_file():
                bzf.write(p, rel_target)
            elif p.is_dir():
                for child in p.rglob("*"):
                    if child.is_file() and "__pycache__" not in child.parts:
                        bzf.write(child, child.relative_to(root).as_posix())

    # 3) 写入目标文件（异常时从 backup_zip 自动回滚）
    updated_files = 0
    try:
        for rel_norm, content in staged_files:
            dst = (root / rel_norm).resolve()
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(content)
            updated_files += 1
    except Exception as write_exc:
        try:
            with zipfile.ZipFile(backup_zip, "r") as bzf:
                for name in bzf.namelist():
                    if not name or name.endswith("/"):
                        continue
                    dst = (root / name).resolve()
                    if root in dst.parents or dst == root:
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_bytes(bzf.read(name))
        except Exception:
            pass
        raise LauncherError(f"覆盖更新文件时出错（已尝试自动回滚备份）：{write_exc}") from write_exc

    return updated_files, backup_zip.name


def perform_one_click_update(
    base_dir: Path | None = None,
    allow_pip_sync: bool = True,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """执行一键安全更新：Git 模式走 --ff-only 拉取；ZIP 模式自动备份后安全覆盖代码。"""
    root = (base_dir or PROJECT_ROOT).resolve()
    old_ver = read_disk_version(root)
    req_before = _file_sha256(root / "requirements.txt")
    info = check_for_updates(base_dir=root, timeout_sec=min(timeout_sec, 12.0))

    if not info["has_update"]:
        return {
            "ok": True,
            "updated": False,
            "mode": info["mode"],
            "old_version": old_ver,
            "new_version": old_ver,
            "old_commit": info["current_commit"],
            "new_commit": info["current_commit"],
            "pip_updated": False,
            "needs_restart": False,
            "message": info["message"],
        }

    # PyInstaller 冻结便携版：字节码固化在 EXE 内，源码覆盖不会生效，直接引导下载新版便携包
    if getattr(sys, "frozen", False):
        rel_url = str(info.get("release_url") or f"https://github.com/{info.get('repo') or DEFAULT_GITHUB_REPO}/releases")
        return {
            "ok": False,
            "updated": False,
            "mode": "portable_frozen",
            "is_frozen": True,
            "old_version": old_ver,
            "new_version": str(info.get("latest_version") or old_ver),
            "release_url": rel_url,
            "pip_updated": False,
            "needs_restart": False,
            "message": (
                f"检测到新版本 v{info.get('latest_version') or ''}：当前为免 Python 便携版 EXE，"
                f"无法通过覆盖源码热更新，请前往 GitHub Releases 下载最新便携版压缩包替换程序目录"
                f"（保留原 config/ 与 runtime/）：{rel_url}"
            ),
        }

    if info["mode"] == "git":
        if info["local_dirty"]:
            raise LauncherError(
                "检测到本地有未提交的源码改动，为防止覆盖你的开发修改，已中止自动拉取（请先 commit/stash 后再更新）。"
            )
        branch = info["branch"]
        pull_res = _run_git(root, ["pull", "--ff-only", "origin", branch], timeout=max(timeout_sec, 30.0))
        if pull_res.returncode != 0:
            err_txt = (pull_res.stderr or pull_res.stdout or "git pull 失败").strip()
            raise LauncherError(f"Git 拉取更新失败：{err_txt}")

        new_ver = read_disk_version(root)
        new_commit = (_run_git(root, ["rev-parse", "--short", "HEAD"]).stdout or "").strip()
        pip_updated = False
        if allow_pip_sync and _file_sha256(root / "requirements.txt") != req_before:
            pip_updated = _sync_pip_requirements(root)
        return {
            "ok": True,
            "updated": True,
            "mode": "git",
            "old_version": old_ver,
            "new_version": new_ver,
            "old_commit": info["current_commit"],
            "new_commit": new_commit,
            "pip_updated": pip_updated,
            "needs_restart": True,
            "message": (
                f"更新完成：v{old_ver} ({info['current_commit']}) → v{new_ver} ({new_commit})"
                + ("，已同步依赖" if pip_updated else "")
                + "，重启客户端即可生效。"
            ),
        }

    # ZIP 归档覆盖更新模式
    dl_url = str(info["download_url"])
    zip_bytes = _http_open(dl_url, timeout=max(timeout_sec, 30.0))
    count, backup_name = _apply_archive_overlay(root, zip_bytes)
    new_ver = read_disk_version(root)
    pip_updated = False
    if allow_pip_sync and _file_sha256(root / "requirements.txt") != req_before:
        pip_updated = _sync_pip_requirements(root)
    return {
        "ok": True,
        "updated": True,
        "mode": "archive",
        "old_version": old_ver,
        "new_version": new_ver,
        "old_commit": "",
        "new_commit": info.get("latest_commit") or "",
        "files_updated": count,
        "backup_name": backup_name,
        "pip_updated": pip_updated,
        "needs_restart": True,
        "message": (
            f"更新完成（已覆盖 {count} 个代码文件，原版备份至 runtime/archives/{backup_name}）："
            f"v{old_ver} → v{new_ver}，本地配置与账号数据已完整保留，重启客户端生效。"
        ),
    }
