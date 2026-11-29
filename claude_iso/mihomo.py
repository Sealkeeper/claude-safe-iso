"""独立 Mihomo 实例配置生成（中转节点 -> 静态住宅出口链式代理）与进程生命周期管理。"""

from __future__ import annotations

import json
import os
import secrets as py_secrets
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

from .config import AccountConfig, GlobalConfig
from .utils import (
    PROJECT_ROOT,
    LauncherError,
    StateStore,
    ensure_dir,
    is_pid_running,
    is_tcp_port_open,
    now_iso,
    resolve_binary,
    tail_file,
    terminate_pid,
    wait_for_port,
)


def resolve_mihomo_bin(global_cfg: GlobalConfig) -> Path:
    """定位 Mihomo 可执行文件。"""
    fallbacks = [
        PROJECT_ROOT / "bin" / "mihomo.exe",
        PROJECT_ROOT / "bin" / "mihomo-windows-amd64.exe",
        PROJECT_ROOT / "mihomo.exe",
    ]
    prog = os.environ.get("ProgramFiles")
    local_app = os.environ.get("LOCALAPPDATA")
    if prog:
        fallbacks.append(Path(prog) / "Clash Verge" / "verge-mihomo.exe")
    if local_app:
        fallbacks.append(Path(local_app) / "Programs" / "Clash Verge" / "verge-mihomo.exe")
    return resolve_binary(
        configured=global_cfg.mihomo_bin,
        fallback_paths=fallbacks,
        exe_names=["mihomo.exe", "mihomo"],
        label="Mihomo",
        config_key="global.mihomo_bin",
    )


def _normalize_proxy_node(raw: dict[str, Any], name: str) -> dict[str, Any]:
    """标准化 Mihomo outbound 节点字典并清理空凭证字段。"""
    node: dict[str, Any] = dict(raw)
    node["name"] = name
    node["type"] = str(node["type"]).strip().lower()
    node["port"] = int(node["port"])
    if node["type"] == "http":
        node.pop("udp", None)
    for opt_key in ("username", "password", "uuid", "sni", "servername"):
        if opt_key in node and node[opt_key] == "":
            node.pop(opt_key)
    return node


def build_mihomo_config(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    controller_secret: str | None = None,
) -> dict[str, Any]:
    """生成该账号专属的 Mihomo 链式代理配置（支持多中转故障转移池，无 DIRECT 回落规则）。"""
    relay_name = f"relay-{account.account_id}"
    exit_name = f"exit-{account.account_id}"
    group_name = f"CHAIN-{account.account_id}"

    proxies_list: list[dict[str, Any]] = []
    proxy_groups: list[dict[str, Any]] = []
    exit_node = _normalize_proxy_node(account.exit_proxy, exit_name)

    if account.use_relay:
        relay_node = _normalize_proxy_node(account.relay, relay_name)
        proxies_list.append(relay_node)

        if account.relay_fallbacks:
            relay_names = [relay_name]
            for idx, fb_raw in enumerate(account.relay_fallbacks, start=1):
                fb_name = f"relay-{account.account_id}-fb{idx}"
                proxies_list.append(_normalize_proxy_node(fb_raw, fb_name))
                relay_names.append(fb_name)

            relay_pool_name = f"RELAY-POOL-{account.account_id}"
            pool_group: dict[str, Any] = {
                "name": relay_pool_name,
                "type": account.relay_strategy,
                "proxies": relay_names,
                "url": "https://www.gstatic.com/generate_204",
                "interval": 120,
            }
            if account.relay_strategy == "url-test":
                pool_group["tolerance"] = 80
            proxy_groups.append(pool_group)
            dialer_target = relay_pool_name
        else:
            dialer_target = relay_name

        # 关键：使用 Mihomo 原生 dialer-proxy 实现「中转节点/中转池 -> 静态住宅出口」两跳链式代理
        exit_node["dialer-proxy"] = dialer_target
    else:
        # 单跳直连出口模式：不挂载 dialer-proxy，直接由本机 Mihomo 连接静态出口节点
        exit_node.pop("dialer-proxy", None)

    proxies_list.append(exit_node)

    proxy_groups.append(
        {
            "name": group_name,
            "type": "select",
            "proxies": [exit_name],
        }
    )

    secret_token = controller_secret or py_secrets.token_hex(16)

    cfg: dict[str, Any] = {
        "mixed-port": account.mihomo_port,
        "allow-lan": bool(account.allow_wsl_lan),
        "bind-address": "*" if account.allow_wsl_lan else "127.0.0.1",
        "mode": "rule",
        "log-level": "info",
        "ipv6": bool(account.ipv6),
        "find-process-mode": "off",
        "external-controller": f"127.0.0.1:{account.controller_port}",
        "secret": secret_token,
        "dns": {
            "enable": True,
            "ipv6": bool(account.ipv6),
            "enhanced-mode": "normal",
            "default-nameserver": list(global_cfg.bootstrap_dns),
            "proxy-server-nameserver": list(global_cfg.bootstrap_dns),
            "respect-rules": True,
            "nameserver": ["https://1.1.1.1/dns-query"],
        },
        "proxies": proxies_list,
        "proxy-groups": proxy_groups,
        # 全量走链式住宅出口，彻底杜绝 MATCH,DIRECT 导致公网直连泄露
        "rules": [f"MATCH,{group_name}"],
    }

    if account.allow_wsl_lan:
        cfg["lan-allowed-ips"] = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]

    return cfg


def write_mihomo_config(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    controller_secret: str | None = None,
) -> Path:
    """将生成的 Mihomo 配置写入 runtime/mihomo/<acc>/config.yaml。"""
    workdir = ensure_dir(global_cfg.runtime_dir / "mihomo" / account.account_id)
    config_path = workdir / "config.yaml"
    cfg_dict = build_mihomo_config(account, global_cfg, controller_secret=controller_secret)
    chain_desc = (
        f"relay-{account.account_id} -> exit-{account.account_id}"
        if account.use_relay
        else f"direct -> exit-{account.account_id}"
    )
    header = f"# 自动生成，请勿手动提交 | account={account.account_id} | chain={chain_desc}\n"
    body = yaml.safe_dump(cfg_dict, sort_keys=False, allow_unicode=True)
    config_path.write_text(header + body, encoding="utf-8")
    return config_path


def get_mihomo_status(account: AccountConfig, state_store: StateStore) -> dict[str, Any]:
    """查询指定账号 Mihomo 实例当前运行状态。"""
    state = state_store.prune_dead_apps(account.account_id)
    info = state.get("mihomo")
    port_open = is_tcp_port_open("127.0.0.1", account.mihomo_port, timeout=0.1)
    pid = int(info["pid"]) if info and info.get("pid") else None
    running = bool(pid and is_pid_running(pid) and port_open)
    return {
        "running": running,
        "pid": pid,
        "port": account.mihomo_port,
        "port_open": port_open,
        "controller_port": account.controller_port,
        "started_at": info.get("started_at") if info else None,
        "config_path": info.get("config_path") if info else None,
        "log_path": info.get("log_path") if info else None,
    }


def start_mihomo(
    account: AccountConfig,
    global_cfg: GlobalConfig,
    state_store: StateStore,
    restart: bool = False,
) -> dict[str, Any]:
    """启动或复用该账号的独立 Mihomo 实例。"""
    account.ensure_secrets_ready()

    current = get_mihomo_status(account, state_store)
    if current["running"] and not restart:
        return current
    if current["pid"] and restart:
        stop_mihomo(account.account_id, state_store, purge_config=False)

    if is_tcp_port_open("127.0.0.1", account.mihomo_port, timeout=0.35):
        raise LauncherError(
            f"端口 127.0.0.1:{account.mihomo_port} 已被非本启动器管理的进程占用，"
            f"请更换 {account.account_id}.mihomo_port 或先释放该端口。"
        )

    mihomo_bin = resolve_mihomo_bin(global_cfg)
    controller_secret = py_secrets.token_hex(16)
    config_path = write_mihomo_config(account, global_cfg, controller_secret=controller_secret)
    workdir = config_path.parent
    log_dir = ensure_dir(global_cfg.runtime_dir / "logs")
    log_path = log_dir / f"mihomo-{account.account_id}.log"

    creationflags = 0
    if os.name == "nt":
        creationflags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )

    with log_path.open("ab") as log_fp:
        proc = subprocess.Popen(
            [str(mihomo_bin), "-d", str(workdir), "-f", str(config_path)],
            cwd=str(workdir),
            stdout=log_fp,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
        )

    if not wait_for_port("127.0.0.1", account.mihomo_port, timeout_sec=10.0, pid=proc.pid):
        terminate_pid(proc.pid, include_tree=True)
        recent = tail_file(log_path, max_lines=15)
        detail = f"\n最近日志 ({log_path}):\n{recent}" if recent else ""
        raise LauncherError(
            f"账号 {account.account_id} 的 Mihomo 未能在 10 秒内监听端口 {account.mihomo_port}。{detail}"
        )

    record = {
        "pid": proc.pid,
        "port": account.mihomo_port,
        "controller_port": account.controller_port,
        "controller_secret": controller_secret,
        "config_path": str(config_path),
        "log_path": str(log_path),
        "started_at": now_iso(),
        "relay_server": str(account.relay.get("server", "")),
        "relay_port": int(account.relay.get("port", 0)),
    }
    state_store.set_mihomo(account.account_id, record)
    return {**record, "running": True, "port_open": True}


def fetch_mihomo_controller_snapshot(
    controller_port: int,
    controller_secret: str | None,
    group_name: str,
    timeout_sec: float = 2.0,
) -> dict[str, Any]:
    """直连本机 Mihomo Controller API（强制无代理），拉取当前策略命中与实时连接链路。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {"Accept": "application/json"}
    if controller_secret:
        headers["Authorization"] = f"Bearer {controller_secret}"

    def _get_json(path: str) -> dict[str, Any] | None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{controller_port}{path}",
            headers=headers,
        )
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                return data if isinstance(data, dict) else None
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            return None

    proxies_data = _get_json("/proxies")
    selected_proxy: str | None = None
    relay_pool_now: str | None = None
    if proxies_data and isinstance(proxies_data.get("proxies"), dict):
        all_proxies = proxies_data["proxies"]
        group_obj = all_proxies.get(group_name)
        if isinstance(group_obj, dict):
            now_val = group_obj.get("now")
            if isinstance(now_val, str):
                selected_proxy = now_val
        if group_name.startswith("CHAIN-"):
            acc_id = group_name[len("CHAIN-") :]
            pool_obj = all_proxies.get(f"RELAY-POOL-{acc_id}")
            if isinstance(pool_obj, dict) and isinstance(pool_obj.get("now"), str):
                relay_pool_now = pool_obj["now"]

    conns_data = _get_json("/connections")
    recent_conns: list[dict[str, Any]] = []
    if conns_data and isinstance(conns_data.get("connections"), list):
        for item in conns_data["connections"][:15]:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            host = str(meta.get("host") or meta.get("destinationIP") or "-")
            dst_port = str(meta.get("destinationPort") or "")
            recent_conns.append(
                {
                    "host": f"{host}:{dst_port}" if dst_port else host,
                    "network": str(meta.get("network") or "tcp").upper(),
                    "rule": str(item.get("rule") or "MATCH"),
                    "chains": [str(c) for c in (item.get("chains") or [])],
                    "upload": int(item.get("upload") or 0),
                    "download": int(item.get("download") or 0),
                }
            )

    return {
        "controller_ok": proxies_data is not None or conns_data is not None,
        "selected_proxy": selected_proxy,
        "relay_pool_now": relay_pool_now,
        "connections": recent_conns,
    }


def stop_mihomo(
    account_id: str,
    state_store: StateStore,
    purge_config: bool = True,
) -> bool:
    """停止指定账号的 Mihomo 实例：确认进程确实退出后才清理状态与临时配置，失败时保留追踪。"""
    state = state_store.load(account_id)
    info = state.get("mihomo")
    stopped = False
    still_alive = False

    if info and info.get("pid"):
        pid = int(info["pid"])
        stopped = terminate_pid(pid, include_tree=True)
        still_alive = is_pid_running(pid)
        if still_alive:
            # 进程顽固未退出时绝不清状态，保留 PID 追踪以便告警或再次停止
            return False

    if purge_config and info and info.get("config_path"):
        cfg_file = Path(info["config_path"])
        try:
            if cfg_file.is_file():
                cfg_file.unlink()
        except OSError:
            pass

    state_store.set_mihomo(account_id, None)
    return stopped
