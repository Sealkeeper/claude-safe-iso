"""安全配置与密钥分离写入器：确保真实密码仅落盘到 config/secrets.env，accounts.yaml 仅保留 ${VAR} 引用。"""

from __future__ import annotations

import os
import re
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import yaml

from .config import (
    ACCOUNT_ID_RE,
    HEX_COLOR_RE,
    ConfigError,
    account_env_prefix,
    load_config,
    parse_env_file,
)

ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_CONFIG_WRITE_LOCK = threading.RLock()
_COMMON_SOCKS5_PORTS = {1080, 1081, 10808, 12324}


def parse_proxy_string(raw: str) -> dict[str, Any]:
    """智能解析常见住宅代理串（socks5://u:p@h:port、http://...、u:p@h:port、h:port:u:p、h:port）。"""
    text = str(raw or "").strip()
    if not text:
        raise ConfigError("代理串不能为空。")

    scheme = "socks5"
    tls = False
    has_scheme = "://" in text

    if has_scheme:
        parsed = urllib.parse.urlparse(text)
        raw_scheme = (parsed.scheme or "socks5").strip().lower()
        if raw_scheme in ("socks5", "socks5h", "socks"):
            scheme = "socks5"
        elif raw_scheme == "https":
            scheme = "http"
            tls = True
        elif raw_scheme == "http":
            scheme = "http"
        else:
            raise ConfigError(f"暂不支持的代理协议：{raw_scheme}（仅支持 socks5 / http / https）")
        if not parsed.hostname or not parsed.port:
            raise ConfigError("代理 URL 缺少主机或端口，请检查格式。")
        return {
            "type": scheme,
            "server": parsed.hostname,
            "port": int(parsed.port),
            "username": urllib.parse.unquote(parsed.username or ""),
            "password": urllib.parse.unquote(parsed.password or ""),
            "tls": tls,
            "udp": scheme == "socks5",
        }

    # 无协议头：支持 user:pass@host:port
    if "@" in text:
        auth_part, host_part = text.rsplit("@", 1)
        if ":" not in host_part:
            raise ConfigError("缺少端口号，请使用 user:pass@host:port 格式。")
        host, port_s = host_part.rsplit(":", 1)
        if not port_s.isdigit():
            raise ConfigError(f"端口无效：{port_s}")
        if ":" in auth_part:
            user, passwd = auth_part.split(":", 1)
        else:
            user, passwd = auth_part, ""
        return {
            "type": "http",
            "server": host.strip(),
            "port": int(port_s),
            "username": user.strip(),
            "password": passwd.strip(),
            "tls": False,
            "udp": True,
        }

    # 冒号分段：host:port:user:pass 或 host:port
    parts = text.split(":", 3)
    if len(parts) == 2 and parts[1].isdigit():
        return {
            "type": "socks5",
            "server": parts[0].strip(),
            "port": int(parts[1]),
            "username": "",
            "password": "",
            "tls": False,
            "udp": True,
        }
    if len(parts) == 4 and parts[1].isdigit():
        p_num = int(parts[1])
        inferred_type = "socks5" if p_num in _COMMON_SOCKS5_PORTS else "http"
        return {
            "type": inferred_type,
            "server": parts[0].strip(),
            "port": p_num,
            "username": parts[2].strip(),
            "password": parts[3].strip(),
            "tls": False,
            "udp": True,
        }

    raise ConfigError(
        "无法识别代理串格式。支持：socks5://user:pass@host:port、http://user:pass@host:port、user:pass@host:port 或 host:port:user:pass"
    )


def update_account_fields(
    config_path: Path,
    secrets_path: Path,
    account_id: str,
    updates: dict[str, Any],
) -> None:
    """增量更新指定账号的非敏感字段（如一键锁定出口 IP / 对齐时区 / 改主题色），不动密钥。"""
    raw = _load_raw_yaml(config_path)
    accounts = raw.get("accounts") or {}
    if account_id not in accounts or not isinstance(accounts[account_id], dict):
        raise ConfigError(f"账号不存在：{account_id}")
    acc = accounts[account_id]
    for k, v in updates.items():
        if v is None:
            acc.pop(k, None)
        else:
            acc[k] = v
    _atomic_write_text_validated(config_path, secrets_path, raw, {})


def _format_env_value(value: str) -> str:
    """必要时为 .env 值加双引号，避免空格或 # 被截断。"""
    cleaned = value.replace("\r", "").replace("\n", "")
    if cleaned == "":
        return ""
    if any(ch in cleaned for ch in (" ", "\t", "#", "'", '"')):
        escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return cleaned


def save_env_updates(secrets_path: Path, updates: dict[str, str]) -> None:
    """增量更新 config/secrets.env，保留原有注释与未改动条目，原子落盘。"""
    secrets_path.parent.mkdir(parents=True, exist_ok=True)
    existing_lines = (
        secrets_path.read_text(encoding="utf-8-sig").splitlines()
        if secrets_path.is_file()
        else ["# 真实节点地址与密码文件（已被 .gitignore 忽略）"]
    )

    remaining = {k: str(v) for k, v in updates.items() if k}
    new_lines: list[str] = []

    for line in existing_lines:
        match = ENV_LINE_RE.match(line)
        if match:
            key = match.group(1)
            if key in remaining:
                new_lines.append(f"{key}={_format_env_value(remaining.pop(key))}")
                continue
        new_lines.append(line)

    if remaining:
        if new_lines and new_lines[-1].strip() != "":
            new_lines.append("")
        for key, val in remaining.items():
            new_lines.append(f"{key}={_format_env_value(val)}")

    tmp = secrets_path.with_name(f"{secrets_path.stem}.{os.getpid()}.{threading.get_ident()}.env.tmp")
    tmp.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    os.replace(tmp, secrets_path)


def _atomic_write_yaml(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# Windows 本地多账号 Claude 隔离启动器配置（可由桌面客户端直接维护）\n"
        "# 真实密码与节点密钥统一存放在 config/secrets.env，本文件仅引用 ${VAR}。\n\n"
    )
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    tmp = path.with_name(f"{path.stem}.{os.getpid()}.{threading.get_ident()}.yaml.tmp")
    tmp.write_text(header + body, encoding="utf-8")
    os.replace(tmp, path)


def _load_raw_yaml(config_path: Path) -> dict[str, Any]:
    if not config_path.is_file():
        raise ConfigError(f"配置文件不存在：{config_path}")
    data = yaml.safe_load(config_path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ConfigError(f"配置文件格式无效：{config_path}")
    data.setdefault("global", {})
    data.setdefault("accounts", {})
    return data


def read_account_secret_values(account_id: str, secrets_path: Path) -> dict[str, str]:
    """读取指定账号在 secrets.env 中的当前密钥值。"""
    prefix = f"{account_env_prefix(account_id)}_"
    env_map = parse_env_file(secrets_path)
    return {
        "relay_server": env_map.get(f"{prefix}RELAY_SERVER", ""),
        "relay_username": env_map.get(f"{prefix}RELAY_USERNAME", ""),
        "relay_password": env_map.get(f"{prefix}RELAY_PASSWORD", ""),
        "relay_uuid": env_map.get(f"{prefix}RELAY_UUID", ""),
        "relay_sni": env_map.get(f"{prefix}RELAY_SNI", ""),
        "exit_server": env_map.get(f"{prefix}EXIT_SERVER", ""),
        "exit_user": env_map.get(f"{prefix}EXIT_USER", ""),
        "exit_pass": env_map.get(f"{prefix}EXIT_PASS", ""),
    }


def _atomic_write_text_validated(
    config_path: Path,
    secrets_path: Path,
    raw_yaml: dict[str, Any],
    secret_updates: dict[str, str],
) -> None:
    """在互斥锁内预写唯一临时副本做强校验（端口冲突/IP格式等），通过后再正式落盘。"""
    with _CONFIG_WRITE_LOCK:
        tag = f"{os.getpid()}.{threading.get_ident()}"
        tmp_cfg = config_path.with_name(f"{config_path.stem}.{tag}.validate.yaml")
        tmp_sec = secrets_path.with_name(f"{secrets_path.stem}.{tag}.validate.env")
        try:
            if secrets_path.is_file():
                tmp_sec.write_text(secrets_path.read_text(encoding="utf-8-sig"), encoding="utf-8")
            save_env_updates(tmp_sec, secret_updates)
            _atomic_write_yaml(tmp_cfg, raw_yaml)
            load_config(config_path=tmp_cfg, secrets_path=tmp_sec)
        finally:
            for p in (tmp_cfg, tmp_sec):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass

        if secret_updates:
            save_env_updates(secrets_path, secret_updates)
        _atomic_write_yaml(config_path, raw_yaml)


def save_account_profile(
    config_path: Path,
    secrets_path: Path,
    account_id: str,
    profile: dict[str, Any],
    secrets_values: dict[str, str],
) -> None:
    """保存单个账号的非敏感配置到 accounts.yaml，并将敏感信息独立写入 secrets.env。"""
    acc_id = account_id.strip()
    if not ACCOUNT_ID_RE.match(acc_id):
        raise ConfigError(f"账号 ID 仅允许字母/数字/_/-：{acc_id!r}")

    prefix = account_env_prefix(acc_id)
    relay_type = str(profile["relay_type"]).strip().lower()
    exit_type = str(profile["exit_type"]).strip().lower()

    raw = _load_raw_yaml(config_path)
    existing_acc = raw["accounts"].get(acc_id, {}) if isinstance(raw["accounts"], dict) else {}
    existing_relay = existing_acc.get("relay", {}) if isinstance(existing_acc, dict) else {}

    # 若中转协议未变更，保留插件/传输层等 Mihomo 高级透传字段
    relay_cfg: dict[str, Any] = {}
    if isinstance(existing_relay, dict) and str(existing_relay.get("type", "")).lower() == relay_type:
        passthrough_keys = (
            "plugin",
            "plugin-opts",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "http-opts",
            "reality-opts",
            "alpn",
            "skip-cert-verify",
            "client-fingerprint",
            "flow",
            "congestion-controller",
            "alterId",
        )
        for k in passthrough_keys:
            if k in existing_relay:
                relay_cfg[k] = existing_relay[k]

    # 构建仅含 ${VAR} 引用的 relay 配置
    relay_cfg.update(
        {
            "type": relay_type,
            "server": f"${{{prefix}_RELAY_SERVER}}",
            "port": int(profile["relay_port"]),
            "udp": bool(profile.get("relay_udp", True)),
        }
    )
    secret_updates: dict[str, str] = {
        f"{prefix}_RELAY_SERVER": secrets_values.get("relay_server", "").strip(),
        f"{prefix}_EXIT_SERVER": secrets_values.get("exit_server", "").strip(),
        f"{prefix}_EXIT_USER": secrets_values.get("exit_user", "").strip(),
        f"{prefix}_EXIT_PASS": secrets_values.get("exit_pass", "").strip(),
    }

    relay_user = secrets_values.get("relay_username", "").strip()
    if relay_user:
        relay_cfg["username"] = f"${{{prefix}_RELAY_USERNAME}}"
        secret_updates[f"{prefix}_RELAY_USERNAME"] = relay_user

    if relay_type == "ss":
        relay_cfg["cipher"] = str(profile.get("relay_cipher") or "aes-256-gcm").strip()
        relay_cfg["password"] = f"${{{prefix}_RELAY_PASSWORD}}"
        secret_updates[f"{prefix}_RELAY_PASSWORD"] = secrets_values.get("relay_password", "").strip()
    elif relay_type in ("vless", "vmess"):
        relay_cfg["uuid"] = f"${{{prefix}_RELAY_UUID}}"
        secret_updates[f"{prefix}_RELAY_UUID"] = secrets_values.get("relay_uuid", "").strip()
        if profile.get("relay_network"):
            relay_cfg["network"] = str(profile["relay_network"]).strip()
        if profile.get("relay_tls", True):
            relay_cfg["tls"] = True
        if secrets_values.get("relay_sni", "").strip():
            relay_cfg["servername"] = f"${{{prefix}_RELAY_SNI}}"
            secret_updates[f"{prefix}_RELAY_SNI"] = secrets_values["relay_sni"].strip()
    elif relay_type in ("trojan", "hysteria2", "tuic"):
        relay_cfg["password"] = f"${{{prefix}_RELAY_PASSWORD}}"
        secret_updates[f"{prefix}_RELAY_PASSWORD"] = secrets_values.get("relay_password", "").strip()
        if secrets_values.get("relay_sni", "").strip():
            relay_cfg["sni"] = f"${{{prefix}_RELAY_SNI}}"
            secret_updates[f"{prefix}_RELAY_SNI"] = secrets_values["relay_sni"].strip()
    else:
        # socks5 / http 等通用中转
        if secrets_values.get("relay_password", "").strip():
            relay_cfg["password"] = f"${{{prefix}_RELAY_PASSWORD}}"
            secret_updates[f"{prefix}_RELAY_PASSWORD"] = secrets_values.get("relay_password", "").strip()
        if profile.get("relay_tls"):
            relay_cfg["tls"] = True

    existing_exit = existing_acc.get("exit", {}) if isinstance(existing_acc, dict) else {}
    if exit_type in ("socks5", "http"):
        exit_cfg: dict[str, Any] = {
            "type": exit_type,
            "server": f"${{{prefix}_EXIT_SERVER}}",
            "port": int(profile["exit_port"]),
            "username": f"${{{prefix}_EXIT_USER}}",
            "password": f"${{{prefix}_EXIT_PASS}}",
            "tls": bool(profile.get("exit_tls", False)),
        }
        if exit_type == "socks5":
            exit_cfg["udp"] = bool(profile.get("exit_udp", True))
    else:
        # 兼容从 Clash Verge 导入的 ss / trojan / vless / vmess / hysteria2 / tuic 住宅出口，保留全部透传字段
        exit_cfg = (
            dict(existing_exit)
            if isinstance(existing_exit, dict) and str(existing_exit.get("type", "")).lower() == exit_type
            else {"type": exit_type}
        )
        exit_cfg["type"] = exit_type
        exit_cfg["server"] = f"${{{prefix}_EXIT_SERVER}}"
        exit_cfg["port"] = int(profile["exit_port"])
        if secrets_values.get("exit_pass", "").strip():
            exit_cfg["password"] = f"${{{prefix}_EXIT_PASS}}"
        if secrets_values.get("exit_user", "").strip():
            exit_cfg["username"] = f"${{{prefix}_EXIT_USER}}"
        exit_cfg["udp"] = bool(profile.get("exit_udp", exit_cfg.get("udp", True)))

    mihomo_port = int(profile["mihomo_port"])
    controller_port = int(profile["controller_port"])
    default_cdp = (
        mihomo_port + 20000 if mihomo_port + 20000 <= 65535 else 30000 + (mihomo_port % 20000)
    )
    cdp_port = int(profile.get("cdp_port") or existing_acc.get("cdp_port") or default_cdp)

    fallbacks = (
        list(profile["relay_fallbacks"])
        if "relay_fallbacks" in profile and isinstance(profile["relay_fallbacks"], list)
        else list(existing_acc.get("relay_fallbacks", []))
        if isinstance(existing_acc, dict)
        else []
    )

    new_acc_block: dict[str, Any] = {
        "display_name": str(profile.get("display_name") or acc_id).strip(),
        "enabled": bool(profile.get("enabled", True)),
        "mihomo_port": mihomo_port,
        "controller_port": controller_port,
        "cdp_port": cdp_port,
        "allow_wsl_lan": bool(profile.get("allow_wsl_lan", False)),
        "ipv6": bool(profile.get("ipv6", False)),
        "expected_exit_ip": str(profile["expected_exit_ip"]).strip(),
        "expected_country": str(profile.get("expected_country") or "").strip().upper() or None,
        "strict_ip_lock": bool(profile.get("strict_ip_lock", True)),
        "block_datacenter_ip": bool(profile.get("block_datacenter_ip", False)),
        "kill_switch_enabled": bool(
            profile.get("kill_switch_enabled", existing_acc.get("kill_switch_enabled", True))
        ),
        "sandbox_mode": str(profile.get("sandbox_mode") or existing_acc.get("sandbox_mode", "auto"))
        .strip()
        .lower(),
        "sandbox_name": str(
            profile.get("sandbox_name") or existing_acc.get("sandbox_name", f"ClaudeIso_{acc_id}")
        ).strip(),
        "cdp_timezone_override": bool(
            profile.get("cdp_timezone_override", existing_acc.get("cdp_timezone_override", True))
        ),
        "accent_color": (
            str(profile.get("accent_color")).strip().upper()
            if profile.get("accent_color") and HEX_COLOR_RE.match(str(profile.get("accent_color")).strip())
            else existing_acc.get("accent_color")
        ),
        "timezone": str(profile.get("timezone") or "America/Los_Angeles").strip(),
        "language": str(profile.get("language") or "en-US").strip(),
        "locale": str(profile.get("locale") or "en_US.UTF-8").strip(),
        "use_relay": bool(profile.get("use_relay", existing_acc.get("use_relay", True))),
        "relay_label": str(
            profile.get("relay_label")
            if "relay_label" in profile
            else existing_acc.get("relay_label", "")
        ).strip(),
        "exit_label": str(
            profile.get("exit_label")
            if "exit_label" in profile
            else existing_acc.get("exit_label", "")
        ).strip(),
        "relay_strategy": str(
            profile.get("relay_strategy") or existing_acc.get("relay_strategy", "fallback")
        )
        .strip()
        .lower(),
        "relay": relay_cfg,
        "relay_fallbacks": fallbacks,
        "exit": exit_cfg,
        "browser": {
            "default": str(profile.get("browser_default") or "chrome").strip().lower(),
            "start_url": str(profile.get("browser_start_url") or "https://claude.ai").strip(),
            "extra_args": list(existing_acc.get("browser", {}).get("extra_args", []))
            if isinstance(existing_acc, dict)
            else [],
        },
        "claude_desktop": {
            "isolate_appdata": bool(profile.get("isolate_appdata", True)),
            "extra_args": list(existing_acc.get("claude_desktop", {}).get("extra_args", []))
            if isinstance(existing_acc, dict)
            else [],
        },
        "claude_code": {
            "backend": str(profile.get("code_backend") or "docker").strip().lower(),
            "workspace_dir": str(profile.get("workspace_dir") or "[TARGET_PATH]").strip(),
            "wsl_distro": str(profile.get("wsl_distro") or f"claude-{acc_id}").strip(),
            "wsl_network_mode": str(profile.get("wsl_network_mode") or "auto").strip().lower(),
            "wsl_workdir": str(profile.get("wsl_workdir") or "~").strip(),
        },
    }
    if new_acc_block["expected_country"] is None:
        new_acc_block.pop("expected_country")
    if not new_acc_block.get("accent_color"):
        new_acc_block.pop("accent_color", None)
    if not new_acc_block.get("relay_label"):
        new_acc_block.pop("relay_label", None)
    if not new_acc_block.get("exit_label"):
        new_acc_block.pop("exit_label", None)
    if not fallbacks:
        new_acc_block.pop("relay_fallbacks")

    raw["accounts"][acc_id] = new_acc_block
    _atomic_write_text_validated(config_path, secrets_path, raw, secret_updates)


def save_global_settings(
    config_path: Path,
    secrets_path: Path,
    updates: dict[str, Any],
) -> None:
    """保存全局二进制路径与防漏开关配置。"""
    raw = _load_raw_yaml(config_path)
    g = raw.setdefault("global", {})
    for key, val in updates.items():
        g[key] = val

    tmp_cfg = config_path.with_suffix(".validate.yaml")
    try:
        _atomic_write_yaml(tmp_cfg, raw)
        load_config(config_path=tmp_cfg, secrets_path=secrets_path)
    finally:
        try:
            if tmp_cfg.exists():
                tmp_cfg.unlink()
        except OSError:
            pass

    _atomic_write_yaml(config_path, raw)


def _collect_referenced_env_keys(obj: Any) -> set[str]:
    """收集配置对象中所有 ${VAR} 引用的密钥键名，防止删号时误删其他账号仍在使用的键。"""
    refs: set[str] = set()
    if isinstance(obj, str):
        for m in re.finditer(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", obj):
            refs.add(m.group(1).upper())
    elif isinstance(obj, dict):
        for v in obj.values():
            refs.update(_collect_referenced_env_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            refs.update(_collect_referenced_env_keys(item))
    return refs


def remove_account_secret_keys(
    secrets_path: Path,
    account_id: str,
    keep_keys: set[str] | None = None,
) -> int:
    """从 config/secrets.env 中清理指定账号前缀的 RELAY/EXIT 密钥条目（跳过仍被引用的键，不留垃圾）。"""
    if not secrets_path.is_file():
        return 0
    prefix = account_env_prefix(account_id)
    key_pat = re.compile(rf"^{re.escape(prefix)}_(?:RELAY|EXIT)(?:_|$)")
    protected = {k.upper() for k in (keep_keys or set())}
    with _CONFIG_WRITE_LOCK:
        lines = secrets_path.read_text(encoding="utf-8-sig").splitlines()
        kept: list[str] = []
        removed = 0
        for line in lines:
            m = ENV_LINE_RE.match(line)
            if m:
                k_up = m.group(1).upper()
                if key_pat.match(k_up) and k_up not in protected:
                    removed += 1
                    continue
            kept.append(line)
        if removed > 0:
            tmp = secrets_path.with_name(f"{secrets_path.stem}.{os.getpid()}.{threading.get_ident()}.env.tmp")
            tmp.write_text("\n".join(kept).rstrip() + "\n", encoding="utf-8")
            os.replace(tmp, secrets_path)
        return removed


def delete_account_profile(
    config_path: Path,
    secrets_path: Path,
    account_id: str,
    remove_secrets: bool = False,
) -> None:
    """从 accounts.yaml 中删除指定账号（至少保留 1 个账号），可选同步清理 secrets.env 中的对应密钥。"""
    with _CONFIG_WRITE_LOCK:
        raw = _load_raw_yaml(config_path)
        accounts = raw.get("accounts", {})
        if account_id not in accounts:
            raise ConfigError(f"账号不存在：{account_id}")
        if len(accounts) <= 1:
            raise ConfigError("至少需要保留 1 个账号配置。")
        del accounts[account_id]
        _atomic_write_yaml(config_path, raw)
        if remove_secrets:
            keep_keys = _collect_referenced_env_keys(raw)
            remove_account_secret_keys(secrets_path, account_id, keep_keys=keep_keys)
        load_config(config_path=config_path, secrets_path=secrets_path)
