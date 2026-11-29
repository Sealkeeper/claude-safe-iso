"""Clash Verge Rev 节点发现与一键脱敏导入（凭据自动分离进 config/secrets.env）。"""

from __future__ import annotations

import copy
import ipaddress
import os
import re
from pathlib import Path
from typing import Any

import yaml

from .config import ConfigError, account_env_prefix, parse_env_file
from .config_editor import _atomic_write_text_validated, _load_raw_yaml

# 优先使用 libyaml C 加速解析器，大幅降低大订阅文件解析耗时
_FAST_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _fast_yaml_load(text: str) -> Any:
    return yaml.load(text, Loader=_FAST_YAML_LOADER)

SUPPORTED_RELAY_TYPES = {
    "ss",
    "trojan",
    "vless",
    "vmess",
    "hysteria2",
    "tuic",
    "http",
    "socks5",
}
SUPPORTED_EXIT_TYPES = SUPPORTED_RELAY_TYPES
MAX_RELAY_FALLBACKS = 6


def get_clash_verge_dir(base_dir: Path | None = None) -> Path:
    """获取 Clash Verge Rev 配置根目录。"""
    if base_dir is not None:
        return base_dir
    appdata = os.environ.get("APPDATA", "")
    return Path(appdata) / "io.github.clash-verge-rev.clash-verge-rev"


def mask_server_hint(server: str) -> str:
    """对节点服务器地址进行脱敏摘要，避免界面或列表泄露完整敏感地址。"""
    raw = str(server or "").strip()
    if not raw:
        return "-"
    try:
        ip_obj = ipaddress.ip_address(raw)
        if ip_obj.version == 4:
            parts = raw.split(".")
            return f"{parts[0]}.{parts[1]}.*.*"
        return raw[:8] + ":***"
    except ValueError:
        pass
    parts = raw.split(".")
    if len(parts) >= 2:
        return f"***{'.'.join(parts[-2:])}"
    return raw[:2] + "***"


def _iter_profile_entries(cv_dir: Path) -> list[dict[str, str]]:
    """读取 Clash Verge profiles.yaml，返回可用订阅/本地节点文件列表。"""
    profiles_dir = cv_dir / "profiles"
    if not profiles_dir.is_dir():
        return []

    p_yaml = cv_dir / "profiles.yaml"
    entries: list[dict[str, str]] = []
    if p_yaml.is_file():
        try:
            data = _fast_yaml_load(p_yaml.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError:
            data = None
        items = data.get("items", []) if isinstance(data, dict) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            itype = str(item.get("type") or "").strip().lower()
            pfile = str(item.get("file") or "").strip()
            if itype not in ("remote", "local") or not pfile:
                continue
            target_file = (profiles_dir / pfile).resolve()
            if target_file.parent != profiles_dir.resolve() or not target_file.is_file():
                continue
            entries.append(
                {
                    "uid": str(item.get("uid") or target_file.stem),
                    "name": str(item.get("name") or target_file.stem),
                    "type": itype,
                    "file": pfile,
                }
            )
    else:
        for yfile in sorted(profiles_dir.glob("*.yaml")):
            entries.append(
                {
                    "uid": yfile.stem,
                    "name": yfile.stem,
                    "type": "local",
                    "file": yfile.name,
                }
            )
    return entries


def _load_profile_proxies(cv_dir: Path, profile_file: str) -> list[dict[str, Any]]:
    profiles_dir = (cv_dir / "profiles").resolve()
    target = (profiles_dir / profile_file).resolve()
    if target.parent != profiles_dir or not target.is_file():
        raise ConfigError(f"未找到指定的 Clash Verge 节点文件：{profile_file}")
    data = _fast_yaml_load(target.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
        raise ConfigError(f"配置文件 {profile_file} 不包含有效的 proxies 列表。")
    return [p for p in data["proxies"] if isinstance(p, dict)]


def discover_clash_verge_profiles(base_dir: Path | None = None) -> dict[str, Any]:
    """扫描本机 Clash Verge Rev 订阅与节点，返回严格脱敏的节点摘要列表。"""
    cv_dir = get_clash_verge_dir(base_dir)
    if not cv_dir.is_dir():
        return {"found": False, "dir": str(cv_dir), "profiles": [], "nodes": []}

    profiles: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []

    for entry in _iter_profile_entries(cv_dir):
        try:
            raw_proxies = _load_profile_proxies(cv_dir, entry["file"])
        except Exception:
            continue
        if not raw_proxies:
            continue

        supported_count = 0
        for idx, px in enumerate(raw_proxies):
            ptype = str(px.get("type") or "").strip().lower()
            if ptype not in SUPPORTED_RELAY_TYPES or "server" not in px or "port" not in px:
                continue
            supported_count += 1
            nodes.append(
                {
                    "profile_uid": entry["uid"],
                    "profile_name": entry["name"],
                    "profile_type": entry["type"],
                    "profile_file": entry["file"],
                    "index": idx,
                    "name": str(px.get("name") or f"node-{idx}"),
                    "type": ptype,
                    "port": int(px.get("port") or 0),
                    "server_hint": mask_server_hint(str(px.get("server") or "")),
                    "tls": bool(px.get("tls", False)),
                    "has_plugin": bool(px.get("plugin") or px.get("network")),
                    "has_auth": bool(px.get("username") or px.get("password") or px.get("uuid")),
                    "can_exit": ptype in SUPPORTED_EXIT_TYPES,
                }
            )

        if supported_count > 0:
            profiles.append(
                {
                    "uid": entry["uid"],
                    "name": entry["name"],
                    "type": entry["type"],
                    "file": entry["file"],
                    "node_count": supported_count,
                }
            )

    return {
        "found": True,
        "dir": str(cv_dir),
        "profiles": profiles,
        "nodes": nodes,
    }


def extract_node_with_secrets(
    raw_node: dict[str, Any],
    var_prefix: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    """将 Clash 节点字典中的敏感凭据抽离为 secrets.env 变量，完整保留传输/插件字段。"""
    node = copy.deepcopy(raw_node)
    node.pop("name", None)
    ptype = str(node.get("type") or "").strip().lower()
    if not ptype or "server" not in node or "port" not in node:
        raise ConfigError("所选节点缺少必要的 type / server / port 字段。")
    node["type"] = ptype
    node["port"] = int(node["port"])

    secrets_out: dict[str, str] = {}
    is_exit = var_prefix.endswith("_EXIT")

    def _bind(field_name: str, env_suffix: str) -> None:
        val = node.get(field_name)
        if val is None:
            return
        val_str = str(val).strip()
        if not val_str:
            node.pop(field_name, None)
            return
        env_key = f"{var_prefix}_{env_suffix}"
        node[field_name] = f"${{{env_key}}}"
        secrets_out[env_key] = val_str

    _bind("server", "SERVER")
    _bind("username", "USER" if is_exit else "USERNAME")
    _bind("password", "PASS" if is_exit else "PASSWORD")
    _bind("uuid", "UUID")
    _bind("token", "TOKEN")
    _bind("private-key", "PRIVATE_KEY")
    _bind("obfs-password", "OBFS_PASSWORD")

    if "sni" in node:
        _bind("sni", "SNI")
    elif "servername" in node:
        _bind("servername", "SNI")

    plugin_opts = node.get("plugin-opts")
    if isinstance(plugin_opts, dict) and plugin_opts.get("password"):
        p_key = f"{var_prefix}_PLUGIN_PASSWORD"
        secrets_out[p_key] = str(plugin_opts["password"]).strip()
        plugin_opts["password"] = f"${{{p_key}}}"

    if ptype == "http":
        node.pop("udp", None)

    return node, secrets_out


def _next_fallback_prefix(acc_prefix: str, raw_acc: dict[str, Any], existing_env: dict[str, str]) -> str:
    """为新增备用中转节点分配不冲突的 secrets.env 变量前缀。"""
    used_indices: set[int] = set()
    pattern = re.compile(rf"^{re.escape(acc_prefix)}_RELAY_FB(\d+)_")
    for k in existing_env:
        m = pattern.match(k)
        if m:
            used_indices.add(int(m.group(1)))

    for fb in raw_acc.get("relay_fallbacks") or []:
        if isinstance(fb, dict):
            for val in fb.values():
                if isinstance(val, str):
                    m = re.search(rf"\$\{{{re.escape(acc_prefix)}_RELAY_FB(\d+)_", val)
                    if m:
                        used_indices.add(int(m.group(1)))

    idx = 1
    while idx in used_indices:
        idx += 1
    return f"{acc_prefix}_RELAY_FB{idx}"


def import_clash_node_to_account(
    config_path: Path,
    secrets_path: Path,
    account_id: str,
    profile_file: str,
    node_index: int,
    role: str = "relay",
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """将 Clash Verge Rev 指定节点脱敏导入到账号（主中转 / 备用中转池 / 静态出口）。"""
    acc_id = account_id.strip()
    role_norm = role.strip().lower()
    if role_norm not in ("relay", "fallback", "exit"):
        raise ConfigError(f"导入角色仅支持 relay / fallback / exit，当前：{role_norm}")

    cv_dir = get_clash_verge_dir(base_dir)
    raw_proxies = _load_profile_proxies(cv_dir, profile_file)
    if node_index < 0 or node_index >= len(raw_proxies):
        raise ConfigError(f"节点索引越界：{node_index}")
    selected = raw_proxies[node_index]
    node_name = str(selected.get("name") or f"node-{node_index}")
    ptype = str(selected.get("type") or "").strip().lower()

    if role_norm == "exit" and ptype not in SUPPORTED_EXIT_TYPES:
        raise ConfigError(f"静态出口 (exit) 仅支持 socks5 或 http 协议，所选节点类型为 {ptype!r}")
    if role_norm in ("relay", "fallback") and ptype not in SUPPORTED_RELAY_TYPES:
        raise ConfigError(f"中转节点暂不支持协议类型：{ptype!r}")

    raw_yaml = _load_raw_yaml(config_path)
    accounts = raw_yaml.get("accounts") or {}
    if acc_id not in accounts or not isinstance(accounts[acc_id], dict):
        raise ConfigError(f"未找到账号 '{acc_id}'")
    acc_block = accounts[acc_id]
    acc_prefix = account_env_prefix(acc_id)

    if role_norm == "relay":
        node_cfg, sec_updates = extract_node_with_secrets(selected, f"{acc_prefix}_RELAY")
        acc_block["use_relay"] = True
        acc_block["relay_label"] = node_name
        acc_block["relay"] = node_cfg
    elif role_norm == "exit":
        node_cfg, sec_updates = extract_node_with_secrets(selected, f"{acc_prefix}_EXIT")
        if "username" not in node_cfg:
            sec_updates.setdefault(f"{acc_prefix}_EXIT_USER", "")
        acc_block["exit_label"] = node_name
        acc_block["exit"] = node_cfg
    else:
        fallbacks = list(acc_block.get("relay_fallbacks") or [])
        if len(fallbacks) >= MAX_RELAY_FALLBACKS:
            raise ConfigError(f"每个账号最多配置 {MAX_RELAY_FALLBACKS} 个备用中转节点。")
        env_map = parse_env_file(secrets_path)
        fb_prefix = _next_fallback_prefix(acc_prefix, acc_block, env_map)
        node_cfg, sec_updates = extract_node_with_secrets(selected, fb_prefix)
        fallbacks.append(node_cfg)
        acc_block["use_relay"] = True
        acc_block["relay_fallbacks"] = fallbacks

    _atomic_write_text_validated(config_path, secrets_path, raw_yaml, sec_updates)
    return {
        "account_id": acc_id,
        "role": role_norm,
        "node_name": node_name,
        "type": ptype,
        "port": int(selected["port"]),
        "secret_keys": sorted(sec_updates.keys()),
    }


def remove_relay_fallback(
    config_path: Path,
    secrets_path: Path,
    account_id: str,
    index: int,
) -> None:
    """从指定账号的备用中转池移除指定下标的节点。"""
    raw_yaml = _load_raw_yaml(config_path)
    accounts = raw_yaml.get("accounts") or {}
    if account_id not in accounts or not isinstance(accounts[account_id], dict):
        raise ConfigError(f"未找到账号 '{account_id}'")
    acc_block = accounts[account_id]
    fallbacks = list(acc_block.get("relay_fallbacks") or [])
    if index < 0 or index >= len(fallbacks):
        raise ConfigError(f"备用中转索引越界：{index}")
    fallbacks.pop(index)
    if fallbacks:
        acc_block["relay_fallbacks"] = fallbacks
    else:
        acc_block.pop("relay_fallbacks", None)
    _atomic_write_text_validated(config_path, secrets_path, raw_yaml, {})
