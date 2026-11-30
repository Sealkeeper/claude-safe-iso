"""多账号配置加载、密钥模板分离解析与强校验。"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .utils import PROJECT_ROOT, LauncherError, ensure_dir

ACCOUNT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
SENSITIVE_FIELDS = {"password", "uuid", "token", "secret", "private-key"}
ACCENT_COLOR_PALETTE = ("#D97757", "#60A5FA", "#34D399", "#A78BFA", "#FBBF24", "#F472B6")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def default_accent_color(index: int) -> str:
    return ACCENT_COLOR_PALETTE[index % len(ACCENT_COLOR_PALETTE)]


def account_env_prefix(account_id: str) -> str:
    """将账号 ID 规范化为合法的 secrets.env 环境变量前缀（兼容连字符与数字开头）。"""
    norm = re.sub(r"[^A-Za-z0-9_]", "_", account_id.strip()).upper()
    if norm and norm[0].isdigit():
        norm = f"ACC_{norm}"
    return norm


class ConfigError(LauncherError):
    """配置或密钥错误。"""


@dataclass(frozen=True)
class GlobalConfig:
    mihomo_bin: str
    chrome_bin: str
    edge_bin: str
    claude_desktop_bin: str
    runtime_dir: Path
    trace_urls: tuple[str, ...]
    trace_timeout_sec: float
    strict_ip_lock: bool
    browser_proxy_scheme: str
    docker_image: str
    docker_block_direct_dns: bool
    bootstrap_dns: tuple[str, ...]
    enable_ip_purity_check: bool = True
    ip_purity_url: str = "https://api.ipapi.is/?q={ip}"
    block_datacenter_ip: bool = False
    sandboxie_bin: str = "auto"
    sandboxie_ini_path: str = "auto"
    kill_switch_enabled: bool = True
    kill_switch_action: str = "stop_mihomo"
    ip_watchdog_interval_sec: int = 30
    multi_source_purity: bool = True
    minimize_to_tray: bool = True


@dataclass(frozen=True)
class AccountConfig:
    account_id: str
    display_name: str
    enabled: bool
    mihomo_port: int
    controller_port: int
    allow_wsl_lan: bool
    ipv6: bool
    expected_exit_ips: tuple[str, ...]
    expected_country: str | None
    strict_ip_lock: bool
    timezone: str
    language: str
    locale: str
    relay: dict[str, Any]
    exit_proxy: dict[str, Any]
    browser: dict[str, Any]
    claude_desktop: dict[str, Any]
    claude_code: dict[str, Any]
    block_datacenter_ip: bool = False
    use_relay: bool = True
    relay_label: str = ""
    exit_label: str = ""
    relay_fallbacks: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    relay_strategy: str = "fallback"
    sandbox_mode: str = "auto"
    sandbox_name: str = ""
    cdp_timezone_override: bool = True
    cdp_port: int = 0
    kill_switch_enabled: bool = True
    accent_color: str = "#D97757"
    unresolved_vars: tuple[str, ...] = field(default_factory=tuple)
    placeholder_fields: tuple[str, ...] = field(default_factory=tuple)

    @property
    def expected_exit_ip_display(self) -> str:
        return ", ".join(self.expected_exit_ips)

    def ensure_secrets_ready(self) -> None:
        """启动前校验该账号不存在未解析的密钥变量或示例占位符。"""
        problems: list[str] = []
        if self.unresolved_vars:
            problems.append(
                f"未在 config/secrets.env 中定义的变量: {', '.join(sorted(set(self.unresolved_vars)))}"
            )
        if self.placeholder_fields:
            problems.append(
                f"仍包含示例占位值 (CHANGE_ME_...): {', '.join(sorted(set(self.placeholder_fields)))}"
            )
        if problems:
            raise ConfigError(f"账号 {self.account_id} 密钥未就绪：" + "；".join(problems))


@dataclass
class AppConfig:
    global_cfg: GlobalConfig
    accounts: dict[str, AccountConfig]
    config_path: Path
    secrets_path: Path
    warnings: list[str] = field(default_factory=list)

    def get_account(self, account_id: str) -> AccountConfig:
        if account_id not in self.accounts:
            available = ", ".join(sorted(self.accounts.keys())) or "(无)"
            raise ConfigError(f"未找到账号 '{account_id}'，可用账号：{available}")
        return self.accounts[account_id]


def parse_env_file(path: Path) -> dict[str, str]:
    """解析标准 .env 文件（支持注释、export 前缀与单双引号）。"""
    env_map: dict[str, str] = {}
    if not path.is_file():
        return env_map

    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            env_map[key] = value
    return env_map


def _interpolate_value(
    value: Any,
    secrets: dict[str, str],
    field_path: str,
    unresolved: list[str],
    placeholders: list[str],
) -> Any:
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            if var_name in secrets and secrets[var_name] != "":
                return secrets[var_name]
            env_val = os.environ.get(var_name)
            if env_val:
                return env_val
            unresolved.append(var_name)
            return match.group(0)

        resolved = ENV_VAR_RE.sub(_replace, value)
        if "CHANGE_ME_" in resolved:
            placeholders.append(field_path)
        return resolved

    if isinstance(value, list):
        return [
            _interpolate_value(item, secrets, f"{field_path}[{idx}]", unresolved, placeholders)
            for idx, item in enumerate(value)
        ]

    if isinstance(value, dict):
        return {
            k: _interpolate_value(v, secrets, f"{field_path}.{k}", unresolved, placeholders)
            for k, v in value.items()
        }

    return value


def _audit_plaintext_secrets(
    raw_block: dict[str, Any],
    account_id: str,
    section: str,
    warnings: list[str],
) -> None:
    for key, val in raw_block.items():
        if key.lower() in SENSITIVE_FIELDS and isinstance(val, str):
            stripped = val.strip()
            if stripped and not ENV_VAR_RE.search(stripped):
                warnings.append(
                    f"[安全提示] 账号 {account_id} 的 {section}.{key} 疑似直接写死明文，"
                    "建议改用 ${VAR_NAME} 并将真实密码放在 config/secrets.env。"
                )


def _validate_port(port: Any, label: str) -> int:
    try:
        port_int = int(port)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{label} 必须是整数端口，当前值：{port!r}") from exc
    if not (1024 <= port_int <= 65535):
        raise ConfigError(f"{label} 端口必须在 1024-65535 之间，当前值：{port_int}")
    return port_int


def _normalize_expected_ips(raw_ip: Any, account_id: str) -> tuple[str, ...]:
    if isinstance(raw_ip, str):
        candidates = [item.strip() for item in raw_ip.split(",") if item.strip()]
    elif isinstance(raw_ip, list):
        candidates = [str(item).strip() for item in raw_ip if str(item).strip()]
    else:
        candidates = []

    if not candidates:
        raise ConfigError(f"账号 {account_id} 必须配置 expected_exit_ip（用于锁死静态出口 IP）。")

    normalized: list[str] = []
    for item in candidates:
        try:
            ip_obj = ipaddress.ip_address(item)
            normalized.append(str(ip_obj))
        except ValueError as exc:
            raise ConfigError(
                f"账号 {account_id} 的 expected_exit_ip 不是合法 IP 地址：{item!r}"
            ) from exc
    return tuple(normalized)


def init_config_files(base_dir: Path | None = None, force: bool = False) -> list[str]:
    """从模板初始化本地 config/accounts.yaml 与 config/secrets.env（不覆盖已有文件）。"""
    root = base_dir or PROJECT_ROOT
    config_dir = root / "config"
    actions: list[str] = []

    pairs = [
        (config_dir / "accounts.example.yaml", config_dir / "accounts.yaml"),
        (config_dir / "secrets.example.env", config_dir / "secrets.env"),
    ]
    for src, dst in pairs:
        if not src.is_file():
            raise ConfigError(f"模板文件缺失：{src}")
        if dst.exists() and not force:
            actions.append(f"已存在，跳过：{dst}")
        else:
            shutil.copy2(src, dst)
            actions.append(f"已生成：{dst}")

    for sub in (
        "runtime/mihomo",
        "runtime/profiles",
        "runtime/state",
        "runtime/logs",
        "runtime/archives",
        "runtime/sandboxie",
        "bin",
    ):
        ensure_dir(root / sub)
    actions.append(f"已准备运行时目录：{root / 'runtime'}")
    return actions


def load_config(
    config_path: Path | None = None,
    secrets_path: Path | None = None,
    base_dir: Path | None = None,
) -> AppConfig:
    """加载并校验多账号配置与独立密钥文件。"""
    root = base_dir or PROJECT_ROOT
    cfg_file = config_path or (root / "config" / "accounts.yaml")
    sec_file = secrets_path or (root / "config" / "secrets.env")

    if not cfg_file.is_file():
        example = root / "config" / "accounts.example.yaml"
        raise ConfigError(
            f"未找到配置文件：{cfg_file}。\n"
            f"请先执行 `python claude-iso.py init` 从模板 {example.name} 生成本地配置与密钥文件。"
        )

    raw_data = yaml.safe_load(cfg_file.read_text(encoding="utf-8-sig"))
    if not isinstance(raw_data, dict):
        raise ConfigError(f"配置文件格式无效（顶层应为 YAML 映射）：{cfg_file}")

    secrets = parse_env_file(sec_file)
    warnings: list[str] = []
    if not sec_file.is_file():
        warnings.append(f"[提示] 未找到密钥文件 {sec_file}，仅使用进程环境变量解析 ${{VAR}}。")

    raw_global = raw_data.get("global") or {}
    if not isinstance(raw_global, dict):
        raise ConfigError("配置项 global 必须为映射结构。")

    runtime_raw = Path(str(raw_global.get("runtime_dir", "runtime")))
    runtime_dir = runtime_raw if runtime_raw.is_absolute() else (root / runtime_raw).resolve()

    browser_scheme = str(raw_global.get("browser_proxy_scheme", "socks5")).strip().lower()
    if browser_scheme not in ("socks5", "http"):
        raise ConfigError(f"global.browser_proxy_scheme 仅支持 socks5 或 http，当前：{browser_scheme}")

    trace_urls = tuple(
        str(u).strip()
        for u in raw_global.get(
            "trace_urls",
            [
                "https://1.1.1.1/cdn-cgi/trace",
                "https://www.cloudflare.com/cdn-cgi/trace",
            ],
        )
        if str(u).strip()
    )
    if not trace_urls:
        raise ConfigError("global.trace_urls 不能为空。")

    bootstrap_dns = tuple(
        str(d).strip()
        for d in raw_global.get("bootstrap_dns", ["223.5.5.5", "119.29.29.29"])
        if str(d).strip()
    )

    kill_switch_action = str(raw_global.get("kill_switch_action", "stop_mihomo")).strip().lower()
    if kill_switch_action not in ("alert_only", "stop_mihomo", "kill_all"):
        raise ConfigError(
            f"global.kill_switch_action 仅支持 alert_only / stop_mihomo / kill_all，当前：{kill_switch_action}"
        )

    watchdog_interval = max(10, int(raw_global.get("ip_watchdog_interval_sec", 30)))

    global_cfg = GlobalConfig(
        mihomo_bin=str(raw_global.get("mihomo_bin", "auto")),
        chrome_bin=str(raw_global.get("chrome_bin", "auto")),
        edge_bin=str(raw_global.get("edge_bin", "auto")),
        claude_desktop_bin=str(raw_global.get("claude_desktop_bin", "auto")),
        runtime_dir=runtime_dir,
        trace_urls=trace_urls,
        trace_timeout_sec=float(raw_global.get("trace_timeout_sec", 12)),
        strict_ip_lock=bool(raw_global.get("strict_ip_lock", True)),
        browser_proxy_scheme=browser_scheme,
        docker_image=str(raw_global.get("docker_image", "claude-iso-code:latest")),
        docker_block_direct_dns=bool(raw_global.get("docker_block_direct_dns", True)),
        bootstrap_dns=bootstrap_dns,
        enable_ip_purity_check=bool(raw_global.get("enable_ip_purity_check", True)),
        ip_purity_url=str(raw_global.get("ip_purity_url", "https://api.ipapi.is/?q={ip}")).strip(),
        block_datacenter_ip=bool(raw_global.get("block_datacenter_ip", False)),
        sandboxie_bin=str(raw_global.get("sandboxie_bin", "auto")),
        sandboxie_ini_path=str(raw_global.get("sandboxie_ini_path", "auto")),
        kill_switch_enabled=bool(raw_global.get("kill_switch_enabled", True)),
        kill_switch_action=kill_switch_action,
        ip_watchdog_interval_sec=watchdog_interval,
        multi_source_purity=bool(raw_global.get("multi_source_purity", True)),
        minimize_to_tray=bool(raw_global.get("minimize_to_tray", True)),
    )

    raw_accounts = raw_data.get("accounts")
    if not isinstance(raw_accounts, dict) or not raw_accounts:
        raise ConfigError("配置项 accounts 不能为空。")

    used_ports: dict[int, str] = {}
    used_acc_ids_lower: dict[str, str] = {}
    used_env_prefixes: dict[str, str] = {}
    used_sandbox_names_lower: dict[str, str] = {}
    used_exit_ips: dict[str, str] = {}
    used_exit_subnets24: dict[str, str] = {}
    doc_placeholder_nets = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )
    accounts: dict[str, AccountConfig] = {}

    for acc_idx, (acc_id_raw, raw_acc) in enumerate(raw_accounts.items()):
        acc_id = str(acc_id_raw).strip()
        if not ACCOUNT_ID_RE.match(acc_id):
            raise ConfigError(f"账号名不合法（仅允许字母/数字/_/-）：{acc_id!r}")
        acc_key_lower = acc_id.lower()
        if acc_key_lower in used_acc_ids_lower:
            raise ConfigError(
                f"账号 ID 大小写冲突（Windows 目录与沙盒名不区分大小写）：{acc_id!r} 与 {used_acc_ids_lower[acc_key_lower]!r} 会共用同一隔离目录。"
            )
        used_acc_ids_lower[acc_key_lower] = acc_id
        env_prefix = account_env_prefix(acc_id)
        if env_prefix in used_env_prefixes:
            raise ConfigError(
                f"账号密钥前缀冲突：{acc_id!r} 与 {used_env_prefixes[env_prefix]!r} 都会映射到 secrets.env 前缀 {env_prefix}_*，请改用不同账号 ID。"
            )
        used_env_prefixes[env_prefix] = acc_id
        if not isinstance(raw_acc, dict):
            raise ConfigError(f"账号 {acc_id} 配置必须为映射结构。")

        mihomo_port = _validate_port(raw_acc.get("mihomo_port"), f"{acc_id}.mihomo_port")
        controller_port = _validate_port(
            raw_acc.get("controller_port", mihomo_port + 10000),
            f"{acc_id}.controller_port",
        )
        default_cdp = (
            mihomo_port + 20000 if mihomo_port + 20000 <= 65535 else 30000 + (mihomo_port % 20000)
        )
        cdp_port = _validate_port(raw_acc.get("cdp_port", default_cdp), f"{acc_id}.cdp_port")
        if len({mihomo_port, controller_port, cdp_port}) < 3:
            raise ConfigError(
                f"账号 {acc_id} 的 mihomo_port({mihomo_port})、controller_port({controller_port}) "
                f"与 cdp_port({cdp_port}) 不能重复。"
            )

        for p, label in (
            (mihomo_port, f"{acc_id}.mihomo_port"),
            (controller_port, f"{acc_id}.controller_port"),
            (cdp_port, f"{acc_id}.cdp_port"),
        ):
            if p in used_ports:
                raise ConfigError(f"端口冲突：{label} ({p}) 已被 {used_ports[p]} 占用。")
            used_ports[p] = label

        use_relay = bool(raw_acc.get("use_relay", True))
        raw_relay = raw_acc.get("relay")
        raw_exit = raw_acc.get("exit")
        if use_relay and (not isinstance(raw_relay, dict) or not raw_relay.get("type")):
            raise ConfigError(f"账号 {acc_id} 缺少合法的 relay 中转节点配置。")
        if not isinstance(raw_exit, dict) or not raw_exit.get("type"):
            raise ConfigError(f"账号 {acc_id} 缺少合法的 exit 静态住宅出口配置。")

        exit_type = str(raw_exit.get("type", "")).strip().lower()
        if exit_type not in ("socks5", "http", "ss", "trojan", "vless", "vmess", "hysteria2", "tuic"):
            raise ConfigError(f"账号 {acc_id} 的 exit.type 不受支持：{exit_type!r}")

        if use_relay and isinstance(raw_relay, dict):
            _audit_plaintext_secrets(raw_relay, acc_id, "relay", warnings)
        _audit_plaintext_secrets(raw_exit, acc_id, "exit", warnings)

        unresolved: list[str] = []
        placeholders: list[str] = []
        if use_relay and isinstance(raw_relay, dict):
            relay = _interpolate_value(raw_relay, secrets, f"{acc_id}.relay", unresolved, placeholders)
        elif isinstance(raw_relay, dict):
            _ign_u: list[str] = []
            _ign_p: list[str] = []
            relay = _interpolate_value(raw_relay, secrets, f"{acc_id}.relay", _ign_u, _ign_p)
        else:
            relay = {}
        exit_proxy = _interpolate_value(raw_exit, secrets, f"{acc_id}.exit", unresolved, placeholders)

        if use_relay and ("port" not in relay or "server" not in relay):
            raise ConfigError(f"账号 {acc_id} 的 relay 必须包含 server 与 port。")
        if "port" not in exit_proxy or "server" not in exit_proxy:
            raise ConfigError(f"账号 {acc_id} 的 exit 必须包含 server 与 port。")

        raw_fallbacks = raw_acc.get("relay_fallbacks") or []
        if not isinstance(raw_fallbacks, list):
            raise ConfigError(f"账号 {acc_id} 的 relay_fallbacks 必须为列表结构。")
        fallbacks: list[dict[str, Any]] = []
        for idx, fb_raw in enumerate(raw_fallbacks):
            if not isinstance(fb_raw, dict) or not fb_raw.get("type"):
                if use_relay:
                    raise ConfigError(f"账号 {acc_id} 的 relay_fallbacks[{idx}] 缺少合法的 type。")
                continue
            if use_relay:
                _audit_plaintext_secrets(fb_raw, acc_id, f"relay_fallbacks[{idx}]", warnings)
                fb_resolved = _interpolate_value(
                    fb_raw, secrets, f"{acc_id}.relay_fallbacks[{idx}]", unresolved, placeholders
                )
            else:
                _fb_u: list[str] = []
                _fb_p: list[str] = []
                fb_resolved = _interpolate_value(
                    fb_raw, secrets, f"{acc_id}.relay_fallbacks[{idx}]", _fb_u, _fb_p
                )
            if use_relay and ("port" not in fb_resolved or "server" not in fb_resolved):
                raise ConfigError(f"账号 {acc_id} 的 relay_fallbacks[{idx}] 必须包含 server 与 port。")
            fallbacks.append(fb_resolved)

        relay_strategy = str(raw_acc.get("relay_strategy", "fallback")).strip().lower()
        if relay_strategy not in ("fallback", "url-test"):
            raise ConfigError(
                f"账号 {acc_id} 的 relay_strategy 仅支持 fallback 或 url-test，当前：{relay_strategy!r}"
            )

        sandbox_mode = str(raw_acc.get("sandbox_mode", "auto")).strip().lower()
        if sandbox_mode not in ("auto", "sandboxie", "process"):
            raise ConfigError(
                f"账号 {acc_id} 的 sandbox_mode 仅支持 auto / sandboxie / process，当前：{sandbox_mode!r}"
            )
        sandbox_name = str(raw_acc.get("sandbox_name") or f"ClaudeIso_{acc_id}").strip()
        sb_key_lower = sandbox_name.lower()
        if sb_key_lower in used_sandbox_names_lower:
            raise ConfigError(
                f"Sandboxie 沙盒名冲突：{acc_id}.sandbox_name ({sandbox_name!r}) 已被账号 {used_sandbox_names_lower[sb_key_lower]!r} 使用，禁止多账号共用同一沙盒。"
            )
        used_sandbox_names_lower[sb_key_lower] = acc_id

        expected_ips = _normalize_expected_ips(raw_acc.get("expected_exit_ip"), acc_id)
        acc_enabled = bool(raw_acc.get("enabled", True))
        if acc_enabled:
            for eip in expected_ips:
                try:
                    ip_obj = ipaddress.ip_address(eip)
                except ValueError:
                    continue
                if any(ip_obj in net for net in doc_placeholder_nets):
                    continue
                if eip in used_exit_ips:
                    raise ConfigError(
                        f"出口 IP 冲突：账号 {acc_id!r} 与 {used_exit_ips[eip]!r} 共用同一锁死出口 IP ({eip})，"
                        "多账号禁止复用同一 IP 以防风控连坐。"
                    )
                used_exit_ips[eip] = acc_id
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    subnet24 = str(ipaddress.ip_network(f"{eip}/24", strict=False))
                    other_acc = used_exit_subnets24.get(subnet24)
                    if other_acc and other_acc != acc_id:
                        warnings.append(
                            f"账号 {acc_id} 与 {other_acc} 的锁死出口 IP 位于同一 /24 网段 ({subnet24})，建议分散到不同网段以降低关联风险。"
                        )
                    else:
                        used_exit_subnets24[subnet24] = acc_id
        expected_country_raw = raw_acc.get("expected_country")
        expected_country = str(expected_country_raw).strip().upper() if expected_country_raw else None

        language = str(raw_acc.get("language", "en-US")).strip()
        default_locale = language.replace("-", "_") + ".UTF-8"
        locale = str(raw_acc.get("locale", default_locale)).strip()

        raw_accent = str(raw_acc.get("accent_color") or "").strip()
        accent_color = raw_accent.upper() if HEX_COLOR_RE.match(raw_accent) else default_accent_color(acc_idx)

        accounts[acc_id] = AccountConfig(
            account_id=acc_id,
            display_name=str(raw_acc.get("display_name", acc_id)),
            enabled=bool(raw_acc.get("enabled", True)),
            mihomo_port=mihomo_port,
            controller_port=controller_port,
            allow_wsl_lan=bool(raw_acc.get("allow_wsl_lan", False)),
            ipv6=bool(raw_acc.get("ipv6", False)),
            expected_exit_ips=expected_ips,
            expected_country=expected_country,
            strict_ip_lock=bool(raw_acc.get("strict_ip_lock", global_cfg.strict_ip_lock)),
            timezone=str(raw_acc.get("timezone", "America/Los_Angeles")).strip(),
            language=language,
            locale=locale,
            relay=relay,
            exit_proxy=exit_proxy,
            browser=dict(raw_acc.get("browser") or {}),
            claude_desktop=dict(raw_acc.get("claude_desktop") or {}),
            claude_code=dict(raw_acc.get("claude_code") or {}),
            block_datacenter_ip=bool(
                raw_acc.get("block_datacenter_ip", global_cfg.block_datacenter_ip)
            ),
            use_relay=use_relay,
            relay_label=str(raw_acc.get("relay_label") or "").strip(),
            exit_label=str(raw_acc.get("exit_label") or "").strip(),
            relay_fallbacks=tuple(fallbacks),
            relay_strategy=relay_strategy,
            sandbox_mode=sandbox_mode,
            sandbox_name=sandbox_name,
            cdp_timezone_override=bool(raw_acc.get("cdp_timezone_override", True)),
            cdp_port=cdp_port,
            kill_switch_enabled=bool(
                raw_acc.get("kill_switch_enabled", global_cfg.kill_switch_enabled)
            ),
            accent_color=accent_color,
            unresolved_vars=tuple(sorted(set(unresolved))),
            placeholder_fields=tuple(sorted(set(placeholders))),
        )

    return AppConfig(
        global_cfg=global_cfg,
        accounts=accounts,
        config_path=cfg_file,
        secrets_path=sec_file,
        warnings=warnings,
    )
