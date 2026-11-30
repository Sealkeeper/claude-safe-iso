"""核心模块单元测试：配置与密钥分离、Mihomo 链式代理、Cloudflare Trace IP 锁、启动参数与 netstat 防漏审计。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from claude_iso.config import ConfigError, init_config_files, load_config, parse_env_file
from claude_iso.launchers import (
    build_browser_spec,
    build_claude_code_docker_spec,
    build_claude_code_native_spec,
    build_claude_code_wsl_spec,
    build_claude_desktop_spec,
    seed_chromium_preferences,
)
from claude_iso.mihomo import build_mihomo_config, write_mihomo_config
from claude_iso.monitor import (
    ProcInfo,
    audit_account_connections,
    is_public_ip,
    is_tun_fake_ip,
    parse_endpoint,
    parse_netstat_output,
    render_plain_dashboard,
)
from claude_iso.utils import PROJECT_ROOT, StateStore
from claude_iso.verifier import parse_cloudflare_trace, parse_ip_purity_payload, verify_account_egress


def _write_sample_project(tmp_dir: Path, secrets_extra: str = "", accounts_override: dict | None = None) -> tuple[Path, Path]:
    cfg_dir = tmp_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    base_accounts = {
        "global": {
            "mihomo_bin": "auto",
            "chrome_bin": "auto",
            "edge_bin": "auto",
            "claude_desktop_bin": "auto",
            "runtime_dir": str(tmp_dir / "runtime"),
            "trace_urls": ["http://trace.test/cdn-cgi/trace"],
            "trace_timeout_sec": 5,
            "strict_ip_lock": True,
            "browser_proxy_scheme": "socks5",
            "docker_image": "claude-iso-code:latest",
            "docker_block_direct_dns": True,
            "bootstrap_dns": ["223.5.5.5"],
        },
        "accounts": {
            "acc1": {
                "display_name": "Acc1 US West",
                "enabled": True,
                "mihomo_port": 17891,
                "controller_port": 27891,
                "allow_wsl_lan": False,
                "ipv6": False,
                "expected_exit_ip": "203.0.113.11",
                "expected_country": "US",
                "strict_ip_lock": True,
                "timezone": "America/Los_Angeles",
                "language": "en-US",
                "locale": "en_US.UTF-8",
                "relay": {
                    "type": "ss",
                    "server": "${ACC1_RELAY_SERVER}",
                    "port": 443,
                    "cipher": "aes-256-gcm",
                    "password": "${ACC1_RELAY_PASSWORD}",
                    "udp": True,
                },
                "exit": {
                    "type": "socks5",
                    "server": "${ACC1_EXIT_SERVER}",
                    "port": 1080,
                    "username": "${ACC1_EXIT_USER}",
                    "password": "${ACC1_EXIT_PASS}",
                    "udp": True,
                },
                "browser": {"default": "chrome", "start_url": "https://claude.ai"},
                "claude_desktop": {"isolate_appdata": True},
                "claude_code": {
                    "backend": "docker",
                    "workspace_dir": str(tmp_dir),
                    "wsl_distro": "claude-acc1",
                    "wsl_network_mode": "auto",
                },
            },
            "acc2": {
                "display_name": "Acc2 US East",
                "enabled": True,
                "mihomo_port": 17892,
                "controller_port": 27892,
                "allow_wsl_lan": True,
                "ipv6": False,
                "expected_exit_ip": "203.0.113.22",
                "expected_country": "US",
                "strict_ip_lock": True,
                "timezone": "America/New_York",
                "language": "en-US",
                "locale": "en_US.UTF-8",
                "relay": {
                    "type": "trojan",
                    "server": "${ACC2_RELAY_SERVER}",
                    "port": 443,
                    "password": "${ACC2_RELAY_PASSWORD}",
                },
                "exit": {
                    "type": "http",
                    "server": "${ACC2_EXIT_SERVER}",
                    "port": 8080,
                    "username": "${ACC2_EXIT_USER}",
                    "password": "${ACC2_EXIT_PASS}",
                    "udp": True,
                },
                "browser": {"default": "edge", "start_url": "https://claude.ai"},
                "claude_desktop": {"isolate_appdata": True},
                "claude_code": {
                    "backend": "wsl",
                    "workspace_dir": str(tmp_dir),
                    "wsl_distro": "claude-acc2",
                    "wsl_network_mode": "nat",
                },
            },
        },
    }
    if accounts_override:
        base_accounts.update(accounts_override)

    cfg_path = cfg_dir / "accounts.yaml"
    cfg_path.write_text(yaml.safe_dump(base_accounts, sort_keys=False), encoding="utf-8")

    sec_path = cfg_dir / "secrets.env"
    sec_content = (
        "# test secrets\n"
        "ACC1_RELAY_SERVER=198.51.100.1\n"
        "export ACC1_RELAY_PASSWORD='secret-relay-1'\n"
        'ACC1_EXIT_SERVER="198.51.100.11"\n'
        "ACC1_EXIT_USER=user1\n"
        "ACC1_EXIT_PASS=pass1\n"
        "ACC2_RELAY_SERVER=198.51.100.2\n"
        "ACC2_RELAY_PASSWORD=secret-relay-2\n"
        "ACC2_EXIT_SERVER=198.51.100.22\n"
        "ACC2_EXIT_USER=user2\n"
        "ACC2_EXIT_PASS=pass2\n"
        + secrets_extra
    )
    sec_path.write_text(sec_content, encoding="utf-8")
    return cfg_path, sec_path


class ConfigAndSecretTests(unittest.TestCase):
    def test_example_templates_load_cleanly(self) -> None:
        app_cfg = load_config(
            config_path=PROJECT_ROOT / "config" / "accounts.example.yaml",
            secrets_path=PROJECT_ROOT / "config" / "secrets.example.env",
        )
        self.assertIn("acc1", app_cfg.accounts)
        self.assertIn("acc2", app_cfg.accounts)
        self.assertIn("acc3", app_cfg.accounts)
        # 示例模板使用 CHANGE_ME_，应被检测出来阻止误直接启动
        with self.assertRaises(ConfigError):
            app_cfg.accounts["acc1"].ensure_secrets_ready()

    def test_secret_interpolation_and_plaintext_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            env_map = parse_env_file(sec_path)
            self.assertEqual(env_map["ACC1_RELAY_PASSWORD"], "secret-relay-1")
            self.assertEqual(env_map["ACC1_EXIT_SERVER"], "198.51.100.11")

            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            acc1.ensure_secrets_ready()
            self.assertEqual(acc1.relay["password"], "secret-relay-1")
            self.assertEqual(acc1.exit_proxy["password"], "pass1")
            self.assertEqual(app_cfg.warnings, [])

            # 写入明文密码应触发安全提示
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc1"]["relay"]["password"] = "raw-plaintext-pass"
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            app_cfg_warn = load_config(config_path=cfg_path, secrets_path=sec_path)
            self.assertTrue(any("疑似直接写死明文" in w for w in app_cfg_warn.warnings))

    def test_port_collision_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc2"]["mihomo_port"] = 17891
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path=cfg_path, secrets_path=sec_path)

    def test_init_does_not_overwrite_existing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_dir = tmp / "config"
            cfg_dir.mkdir()
            (cfg_dir / "accounts.example.yaml").write_text("global: {}\n", encoding="utf-8")
            (cfg_dir / "secrets.example.env").write_text("A=1\n", encoding="utf-8")
            init_config_files(base_dir=tmp)
            (cfg_dir / "secrets.env").write_text("A=REAL\n", encoding="utf-8")
            init_config_files(base_dir=tmp, force=False)
            self.assertEqual((cfg_dir / "secrets.env").read_text(encoding="utf-8"), "A=REAL\n")


class MihomoChainTests(unittest.TestCase):
    def test_dialer_proxy_chain_and_no_direct_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)

            acc1 = app_cfg.get_account("acc1")
            m1 = build_mihomo_config(acc1, app_cfg.global_cfg, controller_secret="tok1")
            self.assertEqual(m1["mixed-port"], 17891)
            self.assertEqual(m1["bind-address"], "127.0.0.1")
            self.assertFalse(m1["allow-lan"])
            self.assertEqual(m1["rules"], ["MATCH,CHAIN-acc1"])
            self.assertEqual(m1["proxies"][0]["name"], "relay-acc1")
            self.assertEqual(m1["proxies"][1]["name"], "exit-acc1")
            self.assertEqual(m1["proxies"][1]["dialer-proxy"], "relay-acc1")
            self.assertTrue(m1["proxies"][1]["udp"])

            acc2 = app_cfg.get_account("acc2")
            m2 = build_mihomo_config(acc2, app_cfg.global_cfg, controller_secret="tok2")
            self.assertEqual(m2["bind-address"], "*")
            self.assertTrue(m2["allow-lan"])
            self.assertIn("172.16.0.0/12", m2["lan-allowed-ips"])
            # HTTP 出口不携带 udp 字段
            self.assertNotIn("udp", m2["proxies"][1])
            self.assertEqual(m2["proxies"][1]["dialer-proxy"], "relay-acc2")

            out_path = write_mihomo_config(acc1, app_cfg.global_cfg, controller_secret="tok1")
            self.assertTrue(out_path.is_file())
            parsed = yaml.safe_load(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["mixed-port"], 17891)


class VerifierTests(unittest.TestCase):
    def test_parse_cloudflare_trace(self) -> None:
        sample = "fl=12f34\nh=www.cloudflare.com\nip=203.0.113.11\nloc=US\ncolo=LAX\nwarp=off\n"
        parsed = parse_cloudflare_trace(sample)
        self.assertEqual(parsed["ip"], "203.0.113.11")
        self.assertEqual(parsed["loc"], "US")
        self.assertEqual(parsed["colo"], "LAX")

    def test_verify_egress_ip_lock_and_proxy_isolation(self) -> None:
        response_state = {"body": "ip=203.0.113.11\nloc=US\ncolo=LAX\nwarp=off\n"}
        captured_proxies: list[dict[str, str]] = []

        class FakeResponse(io.BytesIO):
            def __enter__(self) -> "FakeResponse":
                return self

            def __exit__(self, *args: object) -> None:
                self.close()

        class FakeOpener:
            def open(self, req: object, timeout: float = 0) -> FakeResponse:
                return FakeResponse(response_state["body"].encode("utf-8"))

        def fake_build_opener(handler: object) -> FakeOpener:
            captured_proxies.append(dict(getattr(handler, "proxies", {})))
            return FakeOpener()

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            store = StateStore(app_cfg.global_cfg.runtime_dir)
            acc1 = app_cfg.get_account("acc1")

            # 0) Mihomo 端口未监听 -> 直接拦截
            with patch("claude_iso.verifier.is_tcp_port_open", return_value=False):
                down_res = verify_account_egress(acc1, app_cfg.global_cfg, state_store=store)
                self.assertFalse(down_res.ok)
                self.assertIn("未监听", down_res.reason)

            with (
                patch("claude_iso.verifier.is_tcp_port_open", return_value=True),
                patch("claude_iso.verifier.urllib.request.build_opener", side_effect=fake_build_opener),
            ):
                # 1) 出口 IP 与期望一致 -> 放行，且确认显式走账号专属代理端口
                ok_res = verify_account_egress(acc1, app_cfg.global_cfg, state_store=store)
                self.assertTrue(ok_res.ok)
                self.assertEqual(ok_res.actual_ip, "203.0.113.11")
                self.assertEqual(ok_res.loc, "US")
                self.assertEqual(
                    captured_proxies[-1],
                    {"http": "http://127.0.0.1:17891", "https": "http://127.0.0.1:17891"},
                )

                # 2) 出口 IP 漂移 -> 拒绝启动
                response_state["body"] = "ip=198.51.100.99\nloc=US\ncolo=SJC\nwarp=off\n"
                bad_res = verify_account_egress(acc1, app_cfg.global_cfg, state_store=store)
                self.assertFalse(bad_res.ok)
                self.assertEqual(bad_res.actual_ip, "198.51.100.99")
                self.assertIn("漂移", bad_res.reason)

                # 3) 出口国家不匹配 -> 拒绝启动
                response_state["body"] = "ip=203.0.113.11\nloc=SG\ncolo=SIN\nwarp=off\n"
                country_res = verify_account_egress(acc1, app_cfg.global_cfg, state_store=store)
                self.assertFalse(country_res.ok)
                self.assertIn("出口国家不匹配", country_res.reason)

                saved = store.load("acc1")
                self.assertFalse(saved["last_check"]["ok"])

                # 轻量复检（include_purity=False, include_services=False）在同 IP 下不应清空既有纯净度与 Claude 连通结果
                store.set_last_check(
                    "acc1",
                    {
                        "ok": True,
                        "actual_ip": "203.0.113.11",
                        "purity": {"trust_score": 88, "grade": "A", "ip_type": "住宅 / ISP"},
                        "services": {"claude.ai": {"ok": True, "code": 200, "ms": 320}},
                    },
                )
                with patch(
                    "claude_iso.verifier.fetch_cloudflare_trace",
                    return_value=({"ip": "203.0.113.11", "loc": "US", "colo": "SJC"}, "https://t", 80),
                ):
                    verify_account_egress(
                        acc1,
                        app_cfg.global_cfg,
                        state_store=store,
                        include_purity=False,
                        include_services=False,
                    )
                preserved = store.load("acc1")["last_check"]
                self.assertEqual(preserved["purity"]["trust_score"], 88)
                self.assertTrue(preserved["services"]["claude.ai"]["ok"])


class LauncherSpecTests(unittest.TestCase):
    def test_browser_desktop_docker_wsl_specs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            acc2 = app_cfg.get_account("acc2")

            # Chrome spec + Preferences 加固
            b_spec = build_browser_spec(acc1, app_cfg.global_cfg, browser_kind="chrome", dry_run=True)
            joined = " ".join(b_spec.command)
            self.assertIn("--proxy-server=socks5://127.0.0.1:17891", joined)
            self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", joined)
            if b_spec.sandbox_active:
                self.assertNotIn("--host-resolver-rules=", joined)
            else:
                self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", joined)
            self.assertIn("--disable-quic", joined)
            self.assertIn("--lang=en-US", joined)
            self.assertEqual(b_spec.env["TZ"], "America/Los_Angeles")

            # 验证 seed_chromium_preferences 保留既有配置
            prof = tmp / "prof"
            (prof / "Default").mkdir(parents=True)
            (prof / "Default" / "Preferences").write_text(json.dumps({"custom_keep": 123}), encoding="utf-8")
            prefs_file = seed_chromium_preferences(prof, "en-US")
            prefs = json.loads(prefs_file.read_text(encoding="utf-8"))
            self.assertEqual(prefs["custom_keep"], 123)
            self.assertEqual(prefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp")
            self.assertEqual(prefs["intl"]["accept_languages"], "en-US,en")

            # Claude Desktop spec
            d_spec = build_claude_desktop_spec(acc1, app_cfg.global_cfg, dry_run=True)
            d_joined = " ".join(d_spec.command)
            self.assertIn("--user-data-dir=", d_joined)
            self.assertIn("--proxy-server=http://127.0.0.1:17891", d_joined)
            self.assertEqual(d_spec.env["HTTPS_PROXY"], "http://127.0.0.1:17891")
            self.assertIn("AppData", d_spec.env["APPDATA"])

            # Docker Claude Code spec
            dk_spec = build_claude_code_docker_spec(acc1, app_cfg.global_cfg, dry_run=True)
            dk_joined = " ".join(dk_spec.command)
            self.assertIn("HTTPS_PROXY=http://host.docker.internal:17891", dk_joined)
            self.assertIn("TZ=America/Los_Angeles", dk_joined)
            self.assertIn("CLAUDE_ISO_EXPECTED_IP=203.0.113.11", dk_joined)
            self.assertIn("--dns 127.0.0.1", dk_joined)

            # WSL2 Claude Code spec
            wsl_spec = build_claude_code_wsl_spec(acc2, app_cfg.global_cfg, dry_run=True)
            wsl_joined = " ".join(wsl_spec.command)
            self.assertIn("-d claude-acc2", wsl_joined)
            self.assertIn("17892", wsl_joined)
            self.assertIn("America/New_York", wsl_joined)
            self.assertIn("203.0.113.22", wsl_joined)


class NetstatMonitorTests(unittest.TestCase):
    def test_parse_endpoint_and_public_ip(self) -> None:
        self.assertEqual(parse_endpoint("127.0.0.1:17891"), ("127.0.0.1", 17891))
        self.assertEqual(parse_endpoint("[fe80::1%12]:5353"), ("fe80::1", 5353))
        self.assertEqual(parse_endpoint("*:*"), (None, None))

        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertFalse(is_public_ip("192.168.1.10"))
        self.assertFalse(is_public_ip("10.0.0.1"))
        self.assertFalse(is_public_ip("0.0.0.0"))
        self.assertFalse(is_public_ip("fe80::1"))
        self.assertTrue(is_public_ip("104.18.2.1"))
        self.assertTrue(is_public_ip("2606:4700::1"))

    def test_netstat_leak_detection_and_dashboard_render(self) -> None:
        sample_netstat = """
活动连接

  协议   本地地址               外部地址               状态            PID
  TCP    127.0.0.1:17891        0.0.0.0:0              LISTENING       100
  TCP    192.168.1.5:50001      198.51.100.1:443       ESTABLISHED     100
  TCP    192.168.1.5:50002      8.8.8.8:443            ESTABLISHED     100
  TCP    127.0.0.1:51001        127.0.0.1:17891        ESTABLISHED     201
  TCP    192.168.1.5:51002      104.18.2.1:443         ESTABLISHED     201
  UDP    0.0.0.0:5353           *:*                                    201
  UDP    0.0.0.0:54321          *:*                                    201
  UDP    192.168.1.5:55555      1.1.1.1:443                            201
"""
        conns = parse_netstat_output(sample_netstat)
        self.assertEqual(len(conns), 8)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            profile_path = (app_cfg.global_cfg.runtime_dir / "profiles" / "acc1" / "chrome").resolve()
            procs = {
                100: ProcInfo(pid=100, ppid=1, name="mihomo.exe", cmdline="mihomo.exe -f config.yaml"),
                200: ProcInfo(
                    pid=200,
                    ppid=1,
                    name="chrome.exe",
                    cmdline=f"chrome.exe --user-data-dir={profile_path}",
                ),
                # 模拟 Chrome 子进程（Network Service）
                201: ProcInfo(pid=201, ppid=200, name="chrome.exe", cmdline="chrome.exe --type=utility"),
            }
            state = {
                "account_id": "acc1",
                "mihomo": {"pid": 100, "port": 17891},
                "last_check": {"ok": True, "actual_ip": "203.0.113.11", "loc": "US", "colo": "LAX"},
                "apps": [{"kind": "chrome", "pid": 200}],
            }
            mihomo_st = {"running": True, "pid": 100, "port": 17891}

            audit = audit_account_connections(
                account=acc1,
                global_cfg=app_cfg.global_cfg,
                state=state,
                mihomo_status=mihomo_st,
                connections=conns,
                procs=procs,
                running_containers=set(),
                relay_ips_override={"198.51.100.1"},
            )

            self.assertEqual(audit.proxied_tcp_count, 1)
            self.assertEqual(audit.mdns_udp_count, 1)
            self.assertEqual(len(audit.tcp_leaks), 1)
            self.assertEqual(audit.tcp_leaks[0].category, "PUBLIC_TCP_DIRECT")
            self.assertEqual(audit.tcp_leaks[0].pid, 201)

            # 1 条公网直连 UDP (CRITICAL) + 1 条非回环临时 UDP (WARN)
            self.assertEqual(len(audit.udp_leaks), 2)
            categories = {f.category for f in audit.udp_leaks}
            self.assertEqual(categories, {"PUBLIC_UDP_DIRECT", "NON_LOOPBACK_UDP"})

            # Mihomo 连接 8.8.8.8:443 非中转/非引导 DNS -> 告警
            self.assertEqual(len(audit.mihomo_warnings), 1)
            self.assertEqual(audit.mihomo_warnings[0].category, "MIHOMO_UNEXPECTED_DIRECT")
            self.assertTrue(audit.has_critical_leak)

            rendered = render_plain_dashboard([audit])
            self.assertIn("acc1", rendered)
            self.assertIn("PUBLIC", rendered + " ".join(f.category for f in audit.all_findings))
            self.assertIn("104.18.2.1:443", rendered)


class CliParsingTests(unittest.TestCase):
    def test_start_options_after_positional_and_passthrough(self) -> None:
        from claude_iso.cli import parse_cli_args

        ns1 = parse_cli_args(["start", "acc1", "chrome", "--dry-run"])
        self.assertTrue(ns1.dry_run)
        self.assertEqual(ns1.account, "acc1")
        self.assertEqual(ns1.target, "chrome")
        self.assertEqual(ns1.extra_args, [])

        ns2 = parse_cli_args(
            ["start", "acc1", "code", "--backend", "docker", "--dry-run", "--", "--model", "sonnet"]
        )
        self.assertTrue(ns2.dry_run)
        self.assertEqual(ns2.backend, "docker")
        self.assertEqual(ns2.extra_args, ["--model", "sonnet"])


class ConfigEditorAndGuiTests(unittest.TestCase):
    def test_save_account_keeps_secrets_separated(self) -> None:
        from claude_iso.config_editor import read_account_secret_values, save_account_profile

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            save_account_profile(
                config_path=cfg_path,
                secrets_path=sec_path,
                account_id="acc1",
                profile={
                    "display_name": "Updated Acc1",
                    "enabled": True,
                    "mihomo_port": 17891,
                    "controller_port": 27891,
                    "expected_exit_ip": "203.0.113.55",
                    "expected_country": "US",
                    "strict_ip_lock": True,
                    "timezone": "America/Los_Angeles",
                    "language": "en-US",
                    "locale": "en_US.UTF-8",
                    "allow_wsl_lan": False,
                    "ipv6": False,
                    "relay_type": "ss",
                    "relay_port": 443,
                    "relay_cipher": "aes-256-gcm",
                    "relay_udp": True,
                    "exit_type": "socks5",
                    "exit_port": 1080,
                    "exit_udp": True,
                    "exit_tls": False,
                    "browser_default": "chrome",
                    "browser_start_url": "https://claude.ai",
                    "isolate_appdata": True,
                    "code_backend": "docker",
                    "workspace_dir": str(tmp),
                    "wsl_distro": "claude-acc1",
                    "wsl_network_mode": "auto",
                },
                secrets_values={
                    "relay_server": "new-relay.example.com",
                    "relay_password": "SUPER_SECRET_PASSWORD_999",
                    "exit_server": "198.51.100.55",
                    "exit_user": "res_user_1",
                    "exit_pass": "SUPER_SECRET_EXIT_999",
                },
            )
            # accounts.yaml 中严禁出现真实明文密码
            yaml_text = cfg_path.read_text(encoding="utf-8")
            self.assertNotIn("SUPER_SECRET_PASSWORD_999", yaml_text)
            self.assertNotIn("SUPER_SECRET_EXIT_999", yaml_text)
            self.assertIn("${ACC1_RELAY_PASSWORD}", yaml_text)
            self.assertIn("${ACC1_EXIT_PASS}", yaml_text)

            # secrets.env 中应保存真实密码且可正确加载
            sec_vals = read_account_secret_values("acc1", sec_path)
            self.assertEqual(sec_vals["relay_password"], "SUPER_SECRET_PASSWORD_999")
            self.assertEqual(sec_vals["exit_pass"], "SUPER_SECRET_EXIT_999")

            reloaded = load_config(config_path=cfg_path, secrets_path=sec_path)
            self.assertEqual(reloaded.get_account("acc1").expected_exit_ips, ("203.0.113.55",))
            self.assertEqual(reloaded.warnings, [])

    def test_gui_bridge_and_ui_assets_smoke(self) -> None:
        import os

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication
        from claude_iso.gui import UI_DIR, DesktopBridge

        self.assertTrue((UI_DIR / "index.html").is_file())
        self.assertTrue((UI_DIR / "app.css").is_file())
        self.assertTrue((UI_DIR / "app.js").is_file())

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            bridge = DesktopBridge(
                parent_window=None,
                config_path=cfg_path,
                secrets_path=sec_path,
                auto_monitor=False,
            )
            boot = json.loads(bridge.getBootstrapState())
            self.assertEqual(len(boot["accounts"]), 2)
            self.assertEqual(boot["accounts"][0]["account_id"], "acc1")
            self.assertEqual(boot["accounts"][0]["mihomo_port"], 17891)

            # YAML 预览对密码脱敏
            yaml_preview = bridge.previewMihomoYaml("acc1")
            self.assertIn("dialer-proxy: relay-acc1", yaml_preview)
            self.assertNotIn("secret-relay-1", yaml_preview)
            self.assertIn("********", yaml_preview)

            # Dry-Run 预览含 Web App（CDP 启用时先开 about:blank 再延迟跳转 claude.ai）与本机 Claude Code
            dry_preview = bridge.previewDryRun("acc1")
            self.assertIn("--app=about:blank", dry_preview)
            self.assertIn("https://claude.ai", dry_preview)
            self.assertIn("claude_code_native", dry_preview)

            # 创建与删除账号闭环
            res_create = json.loads(bridge.createAccount("acc9"))
            self.assertTrue(res_create["ok"])
            res_del = json.loads(bridge.deleteAccount("acc9"))
            self.assertTrue(res_del["ok"])

            bridge.shutdown()
            app.processEvents()


class V02UpgradeTests(unittest.TestCase):
    def test_ip_purity_scoring_and_datacenter_gate(self) -> None:
        res_info = parse_ip_purity_payload(
            {
                "is_datacenter": False,
                "is_vpn": False,
                "is_proxy": False,
                "is_tor": False,
                "is_abuser": False,
                "company": {"name": "Comcast", "type": "isp"},
                "asn": {"asn": 7922, "org": "Comcast Cable"},
                "location": {"country_code": "US", "city": "Los Angeles", "timezone": "America/Los_Angeles"},
            },
            source="https://api.ipapi.is/",
        )
        self.assertTrue(res_info.is_residential)
        self.assertGreaterEqual(res_info.trust_score or 0, 90)
        self.assertEqual(res_info.geo_timezone, "America/Los_Angeles")

        dc_info = parse_ip_purity_payload(
            {
                "is_datacenter": True,
                "is_vpn": False,
                "is_proxy": True,
                "is_tor": False,
                "is_abuser": False,
                "company": {"name": "CloudHost", "type": "hosting"},
                "asn": {"asn": 14061, "org": "DigitalOcean"},
                "location": {"country_code": "US", "city": "New York", "timezone": "America/New_York"},
            },
            source="https://api.ipapi.is/",
        )
        self.assertTrue(dc_info.is_datacenter)
        self.assertLess(dc_info.trust_score or 100, 40)

    def test_tun_fake_ip_detection_and_webapp_native_specs(self) -> None:
        self.assertTrue(is_tun_fake_ip("198.18.0.42"))
        self.assertFalse(is_public_ip("198.18.0.42"))

        sample_netstat = "  TCP    192.168.1.5:51000      198.18.0.42:443        ESTABLISHED     201\n"
        conns = parse_netstat_output(sample_netstat)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            procs = {201: ProcInfo(pid=201, ppid=1, name="chrome.exe", cmdline="chrome")}
            state = {"account_id": "acc1", "mihomo": None, "last_check": None, "apps": [{"kind": "chrome", "pid": 201}]}
            audit = audit_account_connections(
                account=acc1,
                global_cfg=app_cfg.global_cfg,
                state=state,
                mihomo_status={"running": False, "pid": None, "port": 17891},
                connections=conns,
                procs=procs,
                running_containers=set(),
                relay_ips_override=set(),
            )
            self.assertEqual(audit.tun_fake_ip_count, 1)
            self.assertEqual(len(audit.tun_warnings), 1)
            self.assertEqual(audit.tun_warnings[0].category, "TUN_FAKE_IP_BYPASS")
            self.assertEqual(len(audit.tcp_leaks), 0)

            # Web App 无边框独立窗口（开启 CDP 时先开 about:blank，覆写确认后自动跳转 claude.ai）+ 本机轻量 Claude Code
            wa = build_browser_spec(acc1, app_cfg.global_cfg, app_mode=True, dry_run=True)
            self.assertEqual(wa.kind, "chrome_webapp")
            self.assertIn("--app=about:blank", " ".join(wa.command))
            self.assertEqual(wa.deferred_url, "https://claude.ai")

            nat = build_claude_code_native_spec(acc1, app_cfg.global_cfg, dry_run=True)
            self.assertEqual(nat.kind, "claude_code_native")
            self.assertEqual(nat.env["HTTPS_PROXY"], "http://127.0.0.1:17891")
            self.assertIn("claude-code-native", nat.env["CLAUDE_CONFIG_DIR"])


class V10UpgradeTests(unittest.TestCase):
    def test_multi_relay_failover_mihomo_config_and_monitor_whitelist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(
                tmp,
                secrets_extra="ACC1_FB1_SERVER=198.51.100.88\nACC1_FB1_PASSWORD=fb-pass-1\n",
            )
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc1"]["relay_strategy"] = "url-test"
            raw["accounts"]["acc1"]["relay_fallbacks"] = [
                {
                    "type": "ss",
                    "server": "${ACC1_FB1_SERVER}",
                    "port": 8443,
                    "cipher": "aes-256-gcm",
                    "password": "${ACC1_FB1_PASSWORD}",
                }
            ]
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            acc1.ensure_secrets_ready()
            self.assertEqual(acc1.cdp_port, 37891)

            mcfg = build_mihomo_config(acc1, app_cfg.global_cfg, controller_secret="s")
            proxy_names = [p["name"] for p in mcfg["proxies"]]
            self.assertEqual(proxy_names, ["relay-acc1", "relay-acc1-fb1", "exit-acc1"])
            self.assertEqual(mcfg["proxies"][2]["dialer-proxy"], "RELAY-POOL-acc1")
            pool = next(g for g in mcfg["proxy-groups"] if g["name"] == "RELAY-POOL-acc1")
            self.assertEqual(pool["type"], "url-test")
            self.assertEqual(pool["proxies"], ["relay-acc1", "relay-acc1-fb1"])

            # Mihomo 连接备用中转 IP 时不应被误报为 MIHOMO_UNEXPECTED_DIRECT
            sample_netstat = "  TCP    192.168.1.5:50010      198.51.100.88:8443     ESTABLISHED     100\n"
            conns = parse_netstat_output(sample_netstat)
            procs = {100: ProcInfo(pid=100, ppid=1, name="mihomo.exe", cmdline="mihomo.exe")}
            state = {"account_id": "acc1", "mihomo": {"pid": 100, "port": 17891}, "apps": []}
            audit = audit_account_connections(
                account=acc1,
                global_cfg=app_cfg.global_cfg,
                state=state,
                mihomo_status={"running": True, "pid": 100, "port": 17891},
                connections=conns,
                procs=procs,
            )
            self.assertEqual(audit.mihomo_warnings, [])

    def test_clash_verge_discovery_and_secret_separated_import(self) -> None:
        from claude_iso.clash_import import (
            discover_clash_verge_profiles,
            import_clash_node_to_account,
            remove_relay_fallback,
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            cv_dir = tmp / "clash-verge"
            (cv_dir / "profiles").mkdir(parents=True)
            (cv_dir / "profiles.yaml").write_text(
                yaml.safe_dump(
                    {
                        "items": [
                            {"uid": "p1", "type": "remote", "name": "TestSub", "file": "sub1.yaml"},
                            {"uid": "m1", "type": "merge", "file": "merge.yaml"},
                        ]
                    },
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            (cv_dir / "profiles" / "sub1.yaml").write_text(
                yaml.safe_dump(
                    {
                        "proxies": [
                            {
                                "name": "US-Plugin-SS",
                                "type": "ss",
                                "server": "relay.secret-provider.example",
                                "port": 443,
                                "cipher": "chacha20-ietf-poly1305",
                                "password": "CLASH_SS_SECRET_XYZ",
                                "plugin": "obfs",
                                "plugin-opts": {"mode": "tls", "host": "cdn.example.com"},
                                "udp": True,
                            },
                            {
                                "name": "JP-HTTP-Relay",
                                "type": "http",
                                "server": "203.0.113.77",
                                "port": 8080,
                                "username": "http_u",
                                "password": "CLASH_HTTP_SECRET_ABC",
                                "tls": True,
                            },
                        ]
                    },
                    sort_keys=False,
                ),
                encoding="utf-8",
            )

            disc = discover_clash_verge_profiles(base_dir=cv_dir)
            self.assertTrue(disc["found"])
            self.assertEqual(len(disc["nodes"]), 2)
            disc_json = json.dumps(disc, ensure_ascii=False)
            self.assertNotIn("CLASH_SS_SECRET_XYZ", disc_json)
            self.assertNotIn("CLASH_HTTP_SECRET_ABC", disc_json)

            # 导入为主中转 + 追加备用中转
            import_clash_node_to_account(
                cfg_path, sec_path, "acc1", "sub1.yaml", 0, role="relay", base_dir=cv_dir
            )
            import_clash_node_to_account(
                cfg_path, sec_path, "acc1", "sub1.yaml", 1, role="fallback", base_dir=cv_dir
            )
            yaml_txt = cfg_path.read_text(encoding="utf-8")
            self.assertNotIn("CLASH_SS_SECRET_XYZ", yaml_txt)
            self.assertNotIn("CLASH_HTTP_SECRET_ABC", yaml_txt)
            self.assertNotIn("relay.secret-provider.example", yaml_txt)
            self.assertIn("plugin: obfs", yaml_txt)

            loaded = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = loaded.get_account("acc1")
            acc1.ensure_secrets_ready()
            self.assertEqual(acc1.relay["password"], "CLASH_SS_SECRET_XYZ")
            self.assertEqual(acc1.relay["plugin-opts"]["mode"], "tls")
            self.assertEqual(len(acc1.relay_fallbacks), 1)
            self.assertEqual(acc1.relay_fallbacks[0]["password"], "CLASH_HTTP_SECRET_ABC")
            self.assertEqual(loaded.warnings, [])

            remove_relay_fallback(cfg_path, sec_path, "acc1", 0)
            reloaded2 = load_config(config_path=cfg_path, secrets_path=sec_path)
            self.assertEqual(len(reloaded2.get_account("acc1").relay_fallbacks), 0)

    def test_multi_source_ip_purity_aggregation_and_breakdown(self) -> None:
        from claude_iso.verifier import aggregate_ip_purity_sources

        # 1) 双 ISP 高分 + 3/3 国家共识
        good = aggregate_ip_purity_sources(
            ipapi_data={
                "is_datacenter": False,
                "is_vpn": False,
                "is_proxy": False,
                "is_tor": False,
                "is_abuser": False,
                "company": {"name": "AT&T Fiber", "type": "isp"},
                "asn": {"asn": 7018, "org": "AT&T", "type": "isp"},
                "location": {"country_code": "US", "city": "Dallas", "timezone": "America/Chicago"},
            },
            ipinfo_data={"country": "US", "city": "Dallas", "org": "AS7018 AT&T Services", "timezone": "America/Chicago"},
            ipapi_com_data={"status": "success", "countryCode": "US", "city": "Dallas", "isp": "AT&T", "hosting": False, "proxy": False},
        )
        self.assertIsNotNone(good)
        assert good is not None
        self.assertEqual(good.grade, "A")
        self.assertTrue(good.is_dual_isp)
        self.assertEqual(good.trust_score, 100)
        self.assertEqual(good.country_consensus, "3/3 US")
        self.assertEqual(good.sources_checked, 3)
        self.assertTrue(any("双 ISP" in b["item"] for b in good.breakdown))

        # 2) 双源机房 + 地理定位冲突
        bad = aggregate_ip_purity_sources(
            ipapi_data={
                "is_datacenter": True,
                "is_vpn": False,
                "is_proxy": True,
                "is_tor": False,
                "is_abuser": False,
                "company": {"name": "Cloud", "type": "hosting"},
                "asn": {"asn": 14061, "type": "hosting"},
                "location": {"country_code": "US"},
            },
            ipinfo_data={"country": "GB"},
            ipapi_com_data={"status": "success", "countryCode": "US", "hosting": True, "proxy": True},
        )
        assert bad is not None
        self.assertEqual(bad.grade, "D")
        self.assertLess(bad.trust_score or 100, 30)
        self.assertIn("冲突", bad.country_consensus or "")

        # 3) 核心风控库 ipapi.is 缺失时绝不虚报 A 级住宅
        degraded = aggregate_ip_purity_sources(
            ipapi_data=None,
            ipinfo_data={"country": "JP", "org": "AS18186 Nebula Global LLC"},
            ipapi_com_data={"status": "success", "countryCode": "JP", "isp": "Nebula", "hosting": False, "proxy": False},
        )
        assert degraded is not None
        self.assertLessEqual(degraded.trust_score or 100, 68)
        self.assertEqual(degraded.grade, "C")
        self.assertEqual(degraded.ip_type, "待核验")

    def test_sandboxie_wfp_ini_and_launch_wrapping(self) -> None:
        from claude_iso.sandboxie import render_sandboxie_section, wrap_command_with_sandboxie
        from claude_iso.utils import LauncherError

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            fake_start = tmp / "Start.exe"
            fake_start.write_text("stub", encoding="utf-8")

            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["global"]["sandboxie_bin"] = str(fake_start)
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            ini_txt = render_sandboxie_section(acc1, app_cfg.global_cfg, workspace_dir=tmp)
            self.assertIn("[ClaudeIso_acc1]", ini_txt)
            self.assertIn("NetworkEnableWFP=y", ini_txt)
            self.assertIn("Port=17891;Protocol=TCP", ini_txt)
            self.assertIn("Port=56640-56671;Protocol=TCP", ini_txt)
            self.assertIn("NetworkAccess=*,Block", ini_txt)
            self.assertIn(r"ClosedFilePath=%APPDATA%\Claude", ini_txt)

            spec = build_browser_spec(acc1, app_cfg.global_cfg, browser_kind="chrome", dry_run=True)
            self.assertTrue(spec.sandbox_active)
            self.assertEqual(spec.command[0], str(fake_start))
            self.assertEqual(spec.command[1], "/box:ClaudeIso_acc1")
            self.assertIn("--remote-debugging-port=37891", " ".join(spec.command))
            self.assertNotIn("--enable-automation", " ".join(spec.command))

            # 验证 wrap_command_with_sandboxie 以及强开 sandboxie 但缺失二进制时拒启动
            wrapped = wrap_command_with_sandboxie(["claude.exe"], "Box1", fake_start)
            self.assertEqual(wrapped, [str(fake_start), "/box:Box1", "claude.exe"])

            raw["global"]["sandboxie_bin"] = str(tmp / "nonexistent-Start.exe")
            raw["accounts"]["acc1"]["sandbox_mode"] = "sandboxie"
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            app_cfg2 = load_config(config_path=cfg_path, secrets_path=sec_path)
            with self.assertRaises(LauncherError):
                build_claude_desktop_spec(app_cfg2.get_account("acc1"), app_cfg2.global_cfg, dry_run=False)

    def test_cdp_guard_ws_frame_and_no_runtime_enable(self) -> None:
        from claude_iso.cdp_guard import _build_ws_client_frame, build_emulation_commands, normalize_cdp_locale

        self.assertEqual(normalize_cdp_locale("en_US.UTF-8"), "en-US")
        cmds = build_emulation_commands("America/New_York", "en_US.UTF-8", session_id="S1", base_id=10)
        methods = [c["method"] for c in cmds]
        self.assertEqual(methods, ["Emulation.setTimezoneOverride", "Emulation.setLocaleOverride"])
        self.assertNotIn("Runtime.enable", json.dumps(cmds))
        self.assertEqual(cmds[0]["params"]["timezoneId"], "America/New_York")
        self.assertEqual(cmds[1]["params"]["locale"], "en-US")
        self.assertEqual(cmds[0]["sessionId"], "S1")

        # 验证 RFC 6455 客户端掩码帧格式（FIN=1, opcode=1, MASK=1）
        msg = '{"id":1}'
        frame = _build_ws_client_frame(msg)
        self.assertEqual(frame[0], 0x81)
        self.assertEqual(frame[1], 0x80 | len(msg))
        mask_key = frame[2:6]
        unmasked = bytes(frame[6 + i] ^ mask_key[i % 4] for i in range(len(msg)))
        self.assertEqual(unmasked.decode("utf-8"), msg)

    def test_kill_switch_on_critical_leak_and_ip_drift(self) -> None:
        from claude_iso.monitor import AccountAudit, LeakFinding, enforce_kill_switch

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            # 1) CRITICAL_LEAK 触发 stop_mihomo 清理状态并写入 kill_events
            store.set_mihomo("acc1", {"pid": 999999, "port": 17891})
            audit1 = AccountAudit(
                account_id="acc1",
                display_name="Acc1",
                enabled=True,
                timezone="America/Los_Angeles",
                language="en-US",
                mihomo_port=17891,
                mihomo_running=True,
                mihomo_pid=999999,
                expected_ip="203.0.113.11",
                last_check=None,
                tcp_leaks=[
                    LeakFinding(
                        account_id="acc1",
                        severity="CRITICAL",
                        category="PUBLIC_TCP_DIRECT",
                        pid=888888,
                        process_name="chrome.exe",
                        proto="TCP",
                        local_addr="192.168.1.5:50000",
                        remote_addr="1.2.3.4:443",
                        state="ESTABLISHED",
                        reason="direct leak",
                    )
                ],
            )
            ev1 = enforce_kill_switch(acc1, audit1, app_cfg.global_cfg, store)
            self.assertIsNotNone(ev1)
            assert ev1 is not None
            self.assertEqual(ev1.trigger, "CRITICAL_LEAK")
            self.assertEqual(ev1.action, "stop_mihomo")
            st1 = store.load("acc1")
            self.assertIsNone(st1["mihomo"])
            self.assertEqual(len(st1["kill_events"]), 1)

            # 2) IP_DRIFT 触发熔断
            audit2 = AccountAudit(
                account_id="acc1",
                display_name="Acc1",
                enabled=True,
                timezone="America/Los_Angeles",
                language="en-US",
                mihomo_port=17891,
                mihomo_running=True,
                mihomo_pid=999999,
                expected_ip="203.0.113.11",
                last_check={"ok": False, "actual_ip": "198.51.100.250"},
            )
            ev2 = enforce_kill_switch(acc1, audit2, app_cfg.global_cfg, store)
            self.assertIsNotNone(ev2)
            assert ev2 is not None
            self.assertEqual(ev2.trigger, "IP_DRIFT")
            self.assertIn("198.51.100.250", ev2.detail)

    def test_profile_archive_reset_and_restore(self) -> None:
        from claude_iso.profile_ops import (
            archive_and_reset_account_profile,
            list_profile_archives,
            restore_profile_archive,
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            prof_file = app_cfg.global_cfg.runtime_dir / "profiles" / "acc1" / "chrome" / "Default" / "Cookies"
            prof_file.parent.mkdir(parents=True, exist_ok=True)
            prof_file.write_text("session-cookie-data", encoding="utf-8")

            res = archive_and_reset_account_profile(acc1, app_cfg.global_cfg, store, wipe_sandbox=False)
            self.assertEqual(res["files_archived"], 1)
            self.assertIsNotNone(res["archive_path"])
            self.assertFalse(prof_file.exists())

            archives = list_profile_archives("acc1", app_cfg.global_cfg)
            self.assertEqual(len(archives), 1)

            restored = restore_profile_archive(acc1, app_cfg.global_cfg, store, archives[0]["name"])
            self.assertEqual(restored["restored_files"], 1)
            self.assertEqual(prof_file.read_text(encoding="utf-8"), "session-cookie-data")

    def test_v10_gui_bridge_smoke(self) -> None:
        import os

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication
        from claude_iso.gui import DesktopBridge

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            bridge = DesktopBridge(
                parent_window=None,
                config_path=cfg_path,
                secrets_path=sec_path,
                auto_monitor=False,
            )
            from claude_iso import __version__ as pkg_version

            boot = json.loads(bridge.getBootstrapState())
            self.assertEqual(boot["version"], pkg_version)
            self.assertIn("sandboxie", boot["detected"])
            self.assertIn("clash_verge", boot["detected"])
            self.assertIn("local_proxy", boot["detected"])
            self.assertEqual(boot["accounts"][0]["cdp_port"], 37891)

            ini_preview = bridge.previewSandboxieIni("acc1")
            self.assertIn("[ClaudeIso_acc1]", ini_preview)
            self.assertIn("NetworkEnableWFP=y", ini_preview)

            cv_res = json.loads(bridge.listClashVergeNodes())
            self.assertTrue(cv_res["ok"])

            # v1.1 体验增强桥接测试：代理串解析与一键对齐时区
            parsed_res = json.loads(bridge.parseProxyString("proxy.example.com:12321:myuser:mypass_country-us"))
            self.assertTrue(parsed_res["ok"])
            self.assertEqual(parsed_res["parsed"]["server"], "proxy.example.com")
            self.assertEqual(parsed_res["parsed"]["port"], 12321)
            self.assertEqual(parsed_res["parsed"]["username"], "myuser")
            self.assertEqual(parsed_res["parsed"]["password"], "mypass_country-us")

            align_res = json.loads(bridge.alignAccountTimezone("acc1", "America/New_York"))
            self.assertTrue(align_res["ok"])
            boot2 = json.loads(bridge.getBootstrapState())
            self.assertEqual(boot2["accounts"][0]["timezone"], "America/New_York")

            bridge.shutdown()
            app.processEvents()


class V11UxUpgradeTests(unittest.TestCase):
    def test_parse_proxy_string_formats(self) -> None:
        from claude_iso.config_editor import parse_proxy_string

        p1 = parse_proxy_string("socks5://alice:p%40ss@198.51.100.10:1080")
        self.assertEqual(p1["type"], "socks5")
        self.assertEqual(p1["server"], "198.51.100.10")
        self.assertEqual(p1["port"], 1080)
        self.assertEqual(p1["username"], "alice")
        self.assertEqual(p1["password"], "p@ss")

        p2 = parse_proxy_string("https://u1:pw1@proxy.example.com:8443")
        self.assertEqual(p2["type"], "http")
        self.assertTrue(p2["tls"])

        p3 = parse_proxy_string("u2:pw2@203.0.113.5:9090")
        self.assertEqual(p3["server"], "203.0.113.5")
        self.assertEqual(p3["port"], 9090)
        self.assertEqual(p3["username"], "u2")

        p4 = parse_proxy_string("proxy.example.com:12321:userA:pass:with:colon")
        self.assertEqual(p4["server"], "proxy.example.com")
        self.assertEqual(p4["port"], 12321)
        self.assertEqual(p4["username"], "userA")
        self.assertEqual(p4["password"], "pass:with:colon")

    def test_timezone_status_noise_reduction_and_accent_border(self) -> None:
        from claude_iso.sandboxie import render_sandboxie_section
        from claude_iso.verifier import check_timezone_status

        with patch("claude_iso.verifier.get_windows_timezone_iana", return_value=("China Standard Time", "Asia/Shanghai")):
            # 已开 CDP 且 IP 地理时区与账号一致 -> 降级为 info（不弹大黄条）
            st_ok = check_timezone_status("America/Los_Angeles", geo_timezone="America/Los_Angeles", cdp_override_enabled=True)
            self.assertEqual(st_ok["level"], "info")
            self.assertFalse(st_ok["geo_mismatch"])

            # IP 地理时区与账号配置不一致 -> warn + 可一键对齐
            st_bad = check_timezone_status("America/Los_Angeles", geo_timezone="America/New_York", cdp_override_enabled=True)
            self.assertEqual(st_bad["level"], "warn")
            self.assertTrue(st_bad["geo_mismatch"])
            self.assertEqual(st_bad["geo_timezone"], "America/New_York")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc1"]["accent_color"] = "#60A5FA"
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            ini_txt = render_sandboxie_section(app_cfg.get_account("acc1"), app_cfg.global_cfg)
            self.assertIn("BorderColor=#60A5FA,on,4", ini_txt)

    def test_optional_relay_single_hop_config_mihomo_and_monitor(self) -> None:
        from claude_iso.monitor import NetConnection, ProcInfo, audit_account_connections

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            # 关闭中转且把 relay 密码改成 CHANGE_ME_ 占位符：单跳模式不应报错也不应标未就绪
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc1"]["use_relay"] = False
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            sec_txt = sec_path.read_text(encoding="utf-8")
            sec_path.write_text(
                sec_txt.replace("RELAY_PASS_ACC1", "CHANGE_ME_RELAY_PASS"),
                encoding="utf-8",
            )

            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            self.assertFalse(acc1.use_relay)
            acc1.ensure_secrets_ready()

            mc = build_mihomo_config(acc1, app_cfg.global_cfg, controller_secret="sec")
            self.assertEqual([p["name"] for p in mc["proxies"]], ["exit-acc1"])
            self.assertNotIn("dialer-proxy", mc["proxies"][0])
            self.assertEqual(mc["rules"], ["MATCH,CHAIN-acc1"])

            # 单跳模式下，Mihomo 直连 exit 服务器 IP（198.51.100.11）不应触发异常告警
            store = StateStore(app_cfg.global_cfg.runtime_dir)
            store.set_mihomo("acc1", {"pid": 5001, "port": 17891})
            procs = {5001: ProcInfo(pid=5001, ppid=1, name="mihomo.exe", cmdline="mihomo.exe")}
            conns = [
                NetConnection(
                    proto="TCP",
                    local_ip="192.168.1.5",
                    local_port=52000,
                    remote_ip="198.51.100.11",
                    remote_port=1080,
                    state="ESTABLISHED",
                    pid=5001,
                )
            ]
            audit = audit_account_connections(
                acc1,
                app_cfg.global_cfg,
                store.load("acc1"),
                {"running": True, "pid": 5001, "port": 17891},
                conns,
                procs,
            )
            self.assertEqual(audit.mihomo_warnings, [])

    def test_desktop_hard_timezone_gate_blocks_mismatch_and_allows_match(self) -> None:
        import os

        from claude_iso.utils import is_windows_tz_matching

        with patch("claude_iso.utils.get_windows_timezone_iana", return_value=("China Standard Time", "Asia/Shanghai")):
            bad = is_windows_tz_matching("America/Los_Angeles")
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["target_win_tz"], "Pacific Standard Time")
            self.assertIn("tzutil /s", bad["command"])

        with patch("claude_iso.utils.get_windows_timezone_iana", return_value=("Pacific Standard Time", "America/Los_Angeles")):
            good = is_windows_tz_matching("America/Los_Angeles")
            self.assertTrue(good["ok"])

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication
        from claude_iso.gui import DesktopBridge

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            bridge = DesktopBridge(
                parent_window=None,
                config_path=cfg_path,
                secrets_path=sec_path,
                auto_monitor=False,
            )
            emitted: list[dict[str, object]] = []
            bridge.actionFinished.connect(lambda s: emitted.append(json.loads(s)))
            with patch("claude_iso.utils.get_windows_timezone_iana", return_value=("China Standard Time", "Asia/Shanghai")):
                chk_res = json.loads(bridge.checkDesktopTimezone("acc1"))
                self.assertFalse(chk_res["ok"])
                bridge.runAction(json.dumps({"action": "launch", "account_id": "acc1", "target": "desktop"}))
                app.processEvents()
            self.assertTrue(emitted)
            self.assertFalse(emitted[0]["ok"])
            self.assertEqual(emitted[0]["detail"]["blocked_by"], "desktop_timezone")
            bridge.shutdown()
            app.processEvents()

    def test_updater_semver_and_archive_overlay_preserves_user_files(self) -> None:
        import io
        import zipfile

        from claude_iso.updater import _apply_archive_overlay, parse_semver, read_disk_version

        self.assertGreater(parse_semver("v1.2.0"), parse_semver("1.1.9"))
        self.assertEqual(parse_semver("1.1.0-rc1"), (1, 1, 0))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "claude_iso").mkdir()
            (root / "claude_iso" / "__init__.py").write_text('__version__ = "1.1.0"\n', encoding="utf-8")
            (root / "config").mkdir()
            (root / "config" / "accounts.yaml").write_text("USER_ACCOUNTS_KEEP\n", encoding="utf-8")
            (root / "config" / "secrets.env").write_text("USER_SECRET_KEEP=1\n", encoding="utf-8")
            (root / "runtime").mkdir()
            (root / "runtime" / "keep.txt").write_text("RUNTIME_KEEP", encoding="utf-8")

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("claude-safe-iso-main/claude_iso/__init__.py", '__version__ = "1.2.0"\n')
                zf.writestr("claude-safe-iso-main/config/accounts.yaml", "OVERWRITE_ATTEMPT")
                zf.writestr("claude-safe-iso-main/config/secrets.env", "OVERWRITE_SECRET")
                zf.writestr("claude-safe-iso-main/config/accounts.example.yaml", "NEW_TEMPLATE")
                zf.writestr("claude-safe-iso-main/runtime/keep.txt", "OVERWRITE_RUNTIME")

            count, backup_name = _apply_archive_overlay(root, buf.getvalue())
            self.assertEqual(count, 2)
            self.assertTrue((root / "runtime" / "archives" / backup_name).is_file())
            self.assertEqual(read_disk_version(root), "1.2.0")
            # 验证用户本地配置、密钥与运行态 100% 未被覆盖
            self.assertEqual((root / "config" / "accounts.yaml").read_text(encoding="utf-8"), "USER_ACCOUNTS_KEEP\n")
            self.assertEqual((root / "config" / "secrets.env").read_text(encoding="utf-8"), "USER_SECRET_KEEP=1\n")
            self.assertEqual((root / "runtime" / "keep.txt").read_text(encoding="utf-8"), "RUNTIME_KEEP")
            self.assertEqual((root / "config" / "accounts.example.yaml").read_text(encoding="utf-8"), "NEW_TEMPLATE")

    def test_guard_stats_and_claude_region(self) -> None:
        from claude_iso.utils import StateStore, check_claude_region_support

        self.assertTrue(check_claude_region_support("JP")["supported"])
        self.assertTrue(check_claude_region_support("US")["supported"])
        self.assertFalse(check_claude_region_support("CN")["supported"])
        self.assertFalse(check_claude_region_support("HK")["supported"])
        self.assertIsNone(check_claude_region_support("")["supported"])

        with tempfile.TemporaryDirectory() as td:
            st = StateStore(Path(td))
            s0 = st.get_guard_stats("acc1")
            self.assertEqual(s0["today"]["egress_checks"], 0)
            st.increment_guard_stats("acc1", egress_checks=2, ip_drifts=1, kill_blocks=1)
            s1 = st.get_guard_stats("acc1")
            self.assertEqual(s1["today"]["egress_checks"], 2)
            self.assertEqual(s1["total"]["egress_checks"], 2)
            self.assertEqual(s1["today"]["ip_drifts"], 1)
            self.assertEqual(s1["total"]["kill_blocks"], 1)

    def test_proxy_failure_never_falls_back_to_direct(self) -> None:
        from unittest.mock import patch

        from claude_iso.mihomo import build_mihomo_config
        from claude_iso.sandboxie import render_sandboxie_section
        from claude_iso.verifier import verify_account_egress

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            # 1) Mihomo 规则死守零 DIRECT / 禁 IPv6 / 强制远端 DNS
            m_cfg = build_mihomo_config(acc1, app_cfg.global_cfg)
            self.assertEqual(m_cfg["rules"], ["MATCH,CHAIN-acc1"])
            self.assertFalse(m_cfg.get("ipv6", True))
            self.assertTrue(m_cfg["dns"].get("respect-rules", False))

            # 2a) 本地代理端口未监听时必须直接失败阻断，绝不直连放行
            with patch("claude_iso.verifier.is_tcp_port_open", return_value=False):
                res = verify_account_egress(acc1, app_cfg.global_cfg, state_store=store)
            self.assertFalse(res.ok)
            self.assertIsNone(res.actual_ip)
            self.assertIn("未监听", res.reason)

            # 2b) 即便本地端口开着但上游代理故障，也必须拦截而非回退直连
            with patch("claude_iso.verifier.is_tcp_port_open", return_value=True):
                res2 = verify_account_egress(acc1, app_cfg.global_cfg, state_store=store)
            self.assertFalse(res2.ok)
            self.assertIsNone(res2.actual_ip)

            # 3) WFP 防火墙默认阻断规则始终存在
            ini_txt = render_sandboxie_section(acc1, app_cfg.global_cfg)
            self.assertIn("NetworkAccess=*,Block", ini_txt)

    def test_sandboxie_fail_closed_and_containment_verification(self) -> None:
        import os
        from unittest.mock import patch

        from claude_iso.launchers import _apply_sandbox_wrapper, execute_launch, LaunchSpec
        from claude_iso.sandboxie import parse_sandboxie_listpids, verify_box_process_containment
        from claude_iso.utils import LauncherError

        # 1) Start.exe /listpids 解析边界
        self.assertEqual(parse_sandboxie_listpids("2\n1234\n5678\n"), [1234, 5678])
        self.assertEqual(parse_sandboxie_listpids("0\n"), [])
        self.assertEqual(parse_sandboxie_listpids(""), [])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            fake_start = tmp / "Start.exe"
            fake_ini = tmp / "SbieIni.exe"
            fake_start.write_text("stub", encoding="utf-8")
            fake_ini.write_text("stub", encoding="utf-8")
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            base_sb = {
                "installed": True,
                "start_exe": str(fake_start),
                "sbie_ini_exe": str(fake_ini),
                "ini_path": str(tmp / "Sandboxie.ini"),
                "installer_path": "",
                "drv_running": False,
                "svc_running": False,
                "driver_healthy": False,
                "driver_detail": "SbieDrv 未运行",
            }

            # 2a) 驱动不健康时直接 Fail-Closed 抛错中止
            with patch("claude_iso.launchers.detect_sandboxie", return_value=dict(base_sb)):
                with self.assertRaises(LauncherError):
                    _apply_sandbox_wrapper(acc1, app_cfg.global_cfg, ["chrome.exe"], dry_run=False)

            healthy_sb = {**base_sb, "drv_running": True, "svc_running": True, "driver_healthy": True, "driver_detail": "OK"}

            # 2b) 策略写入失败时直接中止启动
            with patch("claude_iso.launchers.detect_sandboxie", return_value=healthy_sb), patch(
                "claude_iso.launchers.ensure_sandboxie_box",
                return_value={"installed": True, "applied": False, "detail": "写入拒绝"},
            ):
                with self.assertRaises(LauncherError):
                    _apply_sandbox_wrapper(acc1, app_cfg.global_cfg, ["chrome.exe"], dry_run=False)

            # 2c) WFP 实时核验不通过时直接中止启动
            with patch("claude_iso.launchers.detect_sandboxie", return_value=healthy_sb), patch(
                "claude_iso.launchers.ensure_sandboxie_box",
                return_value={"installed": True, "applied": True, "detail": "ok"},
            ), patch(
                "claude_iso.launchers.verify_sandboxie_wfp_rules",
                return_value={"ok": False, "reason": "缺少 *,Block"},
            ):
                with self.assertRaises(LauncherError):
                    _apply_sandbox_wrapper(acc1, app_cfg.global_cfg, ["chrome.exe"], dry_run=False)

            # 3) 入笼轮询成功 / 超时逻辑 + execute_launch 启动后未进沙盒清理中止
            with patch("claude_iso.sandboxie.list_sandboxie_box_pids", side_effect=[[], [4321]]):
                ok_res = verify_box_process_containment("Box1", fake_start, timeout_sec=1.0, poll_interval=0.01)
                self.assertTrue(ok_res["verified"])
                self.assertEqual(ok_res["pids"], [4321])

            class _FakeProc:
                pid = 7777

            spec = LaunchSpec(
                kind="chrome",
                command=[str(fake_start), "/box:ClaudeIso_acc1", "chrome.exe"],
                env=dict(os.environ),
                profile_dir=None,
                sandbox_active=True,
                sandbox_name="ClaudeIso_acc1",
            )
            with patch("claude_iso.launchers.subprocess.Popen", return_value=_FakeProc()), patch(
                "claude_iso.launchers.verify_box_process_containment",
                return_value={"verified": False, "pids": [], "detail": "未在沙盒检测到进程"},
            ), patch("claude_iso.launchers.terminate_pid") as m_term, patch(
                "claude_iso.launchers.terminate_sandboxie_box"
            ) as m_tbox:
                with self.assertRaises(LauncherError):
                    execute_launch(acc1, spec, store)
                m_term.assert_called_once()
                m_tbox.assert_called_once()

    def test_sandbox_escape_detection_in_monitor(self) -> None:
        from claude_iso.monitor import ProcInfo, audit_account_connections

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            procs = {
                1001: ProcInfo(pid=1001, ppid=1, name="Start.exe", cmdline="Start.exe /box:ClaudeIso_acc1 chrome.exe"),
                1002: ProcInfo(pid=1002, ppid=1001, name="chrome.exe", cmdline="chrome.exe --app=https://claude.ai"),
            }
            state = {"apps": [{"kind": "chrome", "pid": 1001, "sandbox_active": True}], "kill_events": []}

            # 1) 受管 chrome.exe 不在 sandbox_box_pids 内 -> 触发 CRITICAL SANDBOX_ESCAPE
            audit_bad = audit_account_connections(
                account=acc1,
                global_cfg=app_cfg.global_cfg,
                state=state,
                mihomo_status={"running": False, "pid": None},
                connections=[],
                procs=procs,
                sandbox_box_pids={9999},
            )
            self.assertTrue(audit_bad.has_critical_leak)
            self.assertEqual(audit_bad.sandbox_escape_pids, [1002])
            self.assertFalse(audit_bad.sandbox_verified)
            self.assertEqual(audit_bad.sandbox_warnings[0].category, "SANDBOX_ESCAPE")

            # 2) 受管 chrome.exe 在 sandbox_box_pids 内（忽略 Start.exe 包装器）-> sandbox_verified=True 无告警
            audit_ok = audit_account_connections(
                account=acc1,
                global_cfg=app_cfg.global_cfg,
                state=state,
                mihomo_status={"running": False, "pid": None},
                connections=[],
                procs=procs,
                sandbox_box_pids={1002},
            )
            self.assertFalse(audit_ok.has_critical_leak)
            self.assertEqual(audit_ok.sandbox_escape_pids, [])
            self.assertTrue(audit_ok.sandbox_verified)

    def test_v131_global_wfp_target_containment_and_escape_kill(self) -> None:
        from unittest.mock import patch

        from claude_iso.monitor import AccountAudit, enforce_kill_switch
        from claude_iso.sandboxie import (
            render_sandboxie_section,
            verify_box_process_containment,
            verify_sandboxie_wfp_rules,
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            # 1) render_sandboxie_section 必须在 [GlobalSettings] 中声明 NetworkEnableWFP=y
            ini_txt = render_sandboxie_section(acc1, app_cfg.global_cfg)
            self.assertIn("[GlobalSettings]\nNetworkEnableWFP=y", ini_txt)
            box_section = ini_txt.split("[ClaudeIso_acc1]", 1)[1]
            self.assertNotIn("NetworkEnableWFP", box_section)

            # 2) verify_sandboxie_wfp_rules 查 [GlobalSettings]，未开全局 WFP 时必须失败
            fake_ini = tmp / "SbieIni.exe"
            fake_ini.write_text("stub", encoding="utf-8")

            class _FakeRes:
                def __init__(self, rc: int, out: str) -> None:
                    self.returncode = rc
                    self.stdout = out
                    self.stderr = ""

            def _fake_run_no_global(cmd, **kwargs):
                if cmd[1:4] == ["query", "GlobalSettings", "NetworkEnableWFP"]:
                    return _FakeRes(0, "")
                return _FakeRes(0, "*,Allow;Address=127.0.0.1;Port=17891;Protocol=TCP\n*,Block\n")

            with patch("claude_iso.sandboxie.subprocess.run", side_effect=_fake_run_no_global):
                chk_fail = verify_sandboxie_wfp_rules("ClaudeIso_acc1", fake_ini, 17891)
                self.assertFalse(chk_fail["ok"])
                self.assertIn("GlobalSettings", chk_fail["reason"])

            # 3) 先开了 chrome.exe 在盒内，再启动 Claude Desktop 时，绝不因 chrome.exe 假阳通过
            fake_start = tmp / "Start.exe"
            fake_start.write_text("stub", encoding="utf-8")
            with patch("claude_iso.sandboxie.list_sandboxie_box_pids", return_value=[3001]), patch(
                "claude_iso.sandboxie._get_pid_process_name", return_value="chrome.exe"
            ):
                res_desktop = verify_box_process_containment(
                    "ClaudeIso_acc1",
                    fake_start,
                    timeout_sec=0.25,
                    poll_interval=0.05,
                    expected_exe_names=("claude.exe", "claude-desktop.exe"),
                    before_pids={3001},
                )
                self.assertFalse(res_desktop["verified"])

            # 当 claude.exe 真的进入沙盒后通过校验
            with patch("claude_iso.sandboxie.list_sandboxie_box_pids", return_value=[3001, 3002]), patch(
                "claude_iso.sandboxie._get_pid_process_name",
                side_effect=lambda p: "chrome.exe" if p == 3001 else "claude.exe",
            ):
                res_desktop_ok = verify_box_process_containment(
                    "ClaudeIso_acc1",
                    fake_start,
                    timeout_sec=0.25,
                    poll_interval=0.05,
                    expected_exe_names=("claude.exe", "claude-desktop.exe"),
                    before_pids={3001},
                )
                self.assertTrue(res_desktop_ok["verified"])
                self.assertEqual(res_desktop_ok["matched_pids"], [3002])

            # 4) 默认 stop_mihomo 策略下遇到 SANDBOX_ESCAPE，强制查杀脱笼 PID
            audit_esc = AccountAudit(
                account_id="acc1",
                display_name="Acc1",
                enabled=True,
                timezone="America/Los_Angeles",
                language="en-US",
                mihomo_port=17891,
                mihomo_running=True,
                mihomo_pid=999999,
                expected_ip="203.0.113.11",
                last_check=None,
                sandbox_escape_pids=[55555],
            )
            with patch("claude_iso.monitor.terminate_pid", return_value=True) as m_kill:
                ev = enforce_kill_switch(acc1, audit_esc, app_cfg.global_cfg, store)
            self.assertIsNotNone(ev)
            assert ev is not None
            self.assertEqual(ev.trigger, "SANDBOX_ESCAPE")
            self.assertEqual(ev.action, "kill_leaking_pids+stop_mihomo")
            self.assertEqual(ev.killed_pids, (55555,))
            m_kill.assert_any_call(55555, include_tree=True)

    def test_v140_corrupt_archive_restore_preserves_existing_profile(self) -> None:
        from claude_iso.config import ConfigError
        from claude_iso.profile_ops import restore_profile_archive

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            # 准备当前正常登录数据
            prof_file = app_cfg.global_cfg.runtime_dir / "profiles" / "acc1" / "chrome" / "Default" / "Cookies"
            prof_file.parent.mkdir(parents=True, exist_ok=True)
            prof_file.write_text("MUST-SURVIVE-COOKIES", encoding="utf-8")

            # 写入一个损坏的 ZIP 备份（采用合法时间戳文件名以确保走到 ZIP 损坏校验分支）
            arch_dir = app_cfg.global_cfg.runtime_dir / "archives"
            arch_dir.mkdir(parents=True, exist_ok=True)
            bad_zip = arch_dir / "acc1-20261130-120000.zip"
            bad_zip.write_bytes(b"PK\x03\x04NOT_A_VALID_ZIP_PAYLOAD")

            with self.assertRaises(ConfigError) as ctx:
                restore_profile_archive(acc1, app_cfg.global_cfg, store, "acc1-20261130-120000.zip")
            self.assertIn("已损坏", str(ctx.exception))

            # 原浏览器数据 100% 完好无损
            self.assertTrue(prof_file.is_file())
            self.assertEqual(prof_file.read_text(encoding="utf-8"), "MUST-SURVIVE-COOKIES")

    def test_v140_account_pid_prefix_boundary_no_cross_kill(self) -> None:
        from claude_iso.monitor import ProcInfo, discover_account_pids

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            prof_base = (app_cfg.global_cfg.runtime_dir / "profiles").resolve()

            procs = {
                2001: ProcInfo(
                    pid=2001,
                    ppid=1,
                    name="msedge.exe",
                    cmdline=f'"msedge.exe" --user-data-dir="{prof_base / "acc1" / "edge"}"',
                ),
                2010: ProcInfo(
                    pid=2010,
                    ppid=1,
                    name="msedge.exe",
                    cmdline=f'"msedge.exe" --user-data-dir="{prof_base / "acc10" / "edge"}"',
                ),
            }
            _, app_pids = discover_account_pids(acc1, app_cfg.global_cfg, {"apps": []}, procs)
            self.assertIn(2001, app_pids)
            self.assertNotIn(2010, app_pids)

    def test_v140_prune_dead_apps_keeps_alive_sandbox_target(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            store.add_app(
                "acc1",
                {
                    "kind": "edge_webapp",
                    "pid": 1111,  # 假设为已退出的 Start.exe
                    "sandbox_active": True,
                    "sandbox_pids": [2222, 2223],  # 盒内真正活着的 Edge 进程
                },
            )
            with patch("claude_iso.utils.is_pid_running", side_effect=lambda p: int(p) in (2222, 2223)):
                pruned = store.prune_dead_apps("acc1")
            self.assertEqual(len(pruned["apps"]), 1)
            self.assertEqual(pruned["apps"][0]["pid"], 2222)
            self.assertTrue(pruned["apps"][0]["sandbox_active"])

    def test_v140_sandboxie_reload_failure_and_skip_unchanged_rewrite(self) -> None:
        from unittest.mock import patch

        from claude_iso.sandboxie import ensure_sandboxie_box

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            fake_start = tmp / "Start.exe"
            fake_ini = tmp / "SbieIni.exe"
            fake_start.write_text("stub", encoding="utf-8")
            fake_ini.write_text("stub", encoding="utf-8")
            sb_stub = {
                "installed": True,
                "start_exe": str(fake_start),
                "sbie_ini_exe": str(fake_ini),
                "ini_path": str(tmp / "Sandboxie.ini"),
                "installer_path": "",
                "drv_running": True,
                "svc_running": True,
                "driver_healthy": True,
                "driver_detail": "OK",
            }

            class _FakeRes:
                def __init__(self, rc: int, out: str = "") -> None:
                    self.returncode = rc
                    self.stdout = out
                    self.stderr = "reload denied" if rc else ""

            # 1) /reload 返回非 0 必须报 applied=False
            def _run_reload_fail(cmd, **kwargs):
                if "/reload" in cmd:
                    return _FakeRes(1)
                return _FakeRes(0)

            with patch("claude_iso.sandboxie.detect_sandboxie", return_value=sb_stub), patch(
                "claude_iso.sandboxie.subprocess.run", side_effect=_run_reload_fail
            ):
                res_fail = ensure_sandboxie_box(acc1, app_cfg.global_cfg, apply_live=True, force_rewrite=True)
            self.assertFalse(res_fail["applied"])
            self.assertIn("/reload", res_fail["detail"])

            # 2) 第二次配置未变且实时 WFP 核验通过时，必须跳过 19 次重复写入
            with patch("claude_iso.sandboxie.detect_sandboxie", return_value=sb_stub), patch(
                "claude_iso.sandboxie.verify_sandboxie_wfp_rules",
                return_value={"ok": True, "wfp_enabled": True, "rules": [], "reason": "ok"},
            ), patch("claude_iso.sandboxie.subprocess.run") as m_sub:
                res_skip = ensure_sandboxie_box(acc1, app_cfg.global_cfg, apply_live=True)
            self.assertTrue(res_skip["applied"])
            self.assertTrue(res_skip.get("skipped_rewrite"))
            m_sub.assert_not_called()

    def test_v140_state_store_concurrency_and_stop_mihomo_retains_alive(self) -> None:
        import threading
        from unittest.mock import patch

        from claude_iso.mihomo import stop_mihomo

        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            errors: list[Exception] = []

            def _worker_checks() -> None:
                try:
                    for i in range(25):
                        store.set_last_check("acc1", {"ok": True, "seq": i})
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            def _worker_mihomo() -> None:
                try:
                    for i in range(25):
                        store.set_mihomo("acc1", {"pid": 9000 + i, "port": 18891})
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            t1 = threading.Thread(target=_worker_checks)
            t2 = threading.Thread(target=_worker_mihomo)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertEqual(errors, [])
            final_st = store.load("acc1")
            self.assertIsNotNone(final_st["last_check"])
            self.assertIsNotNone(final_st["mihomo"])

            # terminate_pid 失败且进程仍存活时，stop_mihomo 绝不清空 mihomo 状态
            with patch("claude_iso.mihomo.terminate_pid", return_value=False), patch(
                "claude_iso.mihomo.is_pid_running", return_value=True
            ):
                stopped = stop_mihomo("acc1", store, purge_config=False)
            self.assertFalse(stopped)
            self.assertIsNotNone(store.load("acc1")["mihomo"])

    def test_v140_cdp_handshake_no_frame_drop_and_updater_corrupt_zip(self) -> None:
        import base64
        import hashlib
        import socket
        import threading

        from claude_iso.cdp_guard import WS_GUID, _read_ws_frame, _ws_handshake
        from claude_iso.updater import _apply_archive_overlay
        from claude_iso.utils import LauncherError

        # 1) 模拟服务端把 HTTP 101 响应与首个 WebSocket 文本帧粘连在同一个包里发回
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _ws_server() -> None:
            conn, _ = srv.accept()
            try:
                req = conn.recv(4096).decode("latin-1")
                sec_key = ""
                for line in req.splitlines():
                    if line.lower().startswith("sec-websocket-key:"):
                        sec_key = line.split(":", 1)[1].strip()
                accept = base64.b64encode(hashlib.sha1((sec_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                http_101 = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                payload = b'{"hello":"cdp"}'
                ws_frame = bytes([0x81, len(payload)]) + payload
                conn.sendall(http_101 + ws_frame)
            finally:
                conn.close()
                srv.close()

        th = threading.Thread(target=_ws_server, daemon=True)
        th.start()
        cli_sock = _ws_handshake(f"ws://127.0.0.1:{port}/devtools/browser/test", timeout=2.0)
        try:
            frame = _read_ws_frame(cli_sock)
            self.assertIsNotNone(frame)
            assert frame is not None
            self.assertEqual(frame[0], 0x1)
            self.assertEqual(frame[1], b'{"hello":"cdp"}')
        finally:
            cli_sock.close()
        th.join(timeout=2.0)

        # 2) 更新器遇到损坏 ZIP 时绝不破坏现有源码
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "claude_iso").mkdir()
            init_f = root / "claude_iso" / "__init__.py"
            init_f.write_text('__version__ = "1.4.0"\n', encoding="utf-8")
            with self.assertRaises(LauncherError):
                _apply_archive_overlay(root, b"CORRUPT_ZIP_DATA")
            self.assertEqual(init_f.read_text(encoding="utf-8"), '__version__ = "1.4.0"\n')

    def test_v141_strict_proxy_ignores_bypass_and_listpids_error_safe(self) -> None:
        import urllib.request
        from unittest.mock import patch

        from claude_iso.sandboxie import list_sandboxie_box_pids, render_sandboxie_section
        from claude_iso.verifier import _StrictProxyHandler

        # 1) 即使系统 proxy_bypass 返回 True（如 NO_PROXY=*），_StrictProxyHandler 依然强行绑定目标代理
        handler = _StrictProxyHandler("http://127.0.0.1:18891")
        req = urllib.request.Request("https://www.cloudflare.com/cdn-cgi/trace")
        with patch("urllib.request.proxy_bypass", return_value=True):
            handler.proxy_open(req, "http://127.0.0.1:18891", "https")
        self.assertEqual(req.host, "127.0.0.1:18891")

        # 2) /listpids 命令超时或非 0 退出码时返回 None（而非空列表 []），防止巡检误杀正常浏览器
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fake_start = tmp / "Start.exe"
            fake_start.write_text("stub", encoding="utf-8")

            class _FailRes:
                returncode = 1
                stdout = ""

            with patch("claude_iso.sandboxie.subprocess.run", return_value=_FailRes()):
                self.assertIsNone(list_sandboxie_box_pids("ClaudeIso_acc1", fake_start))

            with patch("claude_iso.sandboxie.subprocess.run", side_effect=TimeoutError("timeout")):
                self.assertIsNone(list_sandboxie_box_pids("ClaudeIso_acc1", fake_start))

            # 3) 沙盒默认封禁本项目 config/ 与 runtime/mihomo/ 目录，防越权读取密钥与明文配置
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            ini_txt = render_sandboxie_section(app_cfg.get_account("acc1"), app_cfg.global_cfg)
            self.assertIn("ClosedFilePath=", ini_txt)
            self.assertIn(str((app_cfg.global_cfg.runtime_dir / "mihomo").resolve()), ini_txt)

    def test_delete_account_with_optional_purge_cleans_files_and_secrets(self) -> None:
        from unittest.mock import patch

        from claude_iso.config_editor import delete_account_profile
        from claude_iso.profile_ops import purge_account_local_data

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc2 = app_cfg.get_account("acc2")
            rt = app_cfg.global_cfg.runtime_dir
            store = StateStore(rt)

            # 为 acc1 与 acc2 同时制造运行目录、状态、日志与沙盒配置
            for aid in ("acc1", "acc2"):
                (rt / "profiles" / aid / "edge").mkdir(parents=True, exist_ok=True)
                (rt / "profiles" / aid / "edge" / "Cookies").write_text(f"cookie-{aid}", encoding="utf-8")
                (rt / "mihomo" / aid).mkdir(parents=True, exist_ok=True)
                (rt / "mihomo" / aid / "config.yaml").write_text("mixed-port: 17891\n", encoding="utf-8")
                (rt / "state").mkdir(parents=True, exist_ok=True)
                (rt / "state" / f"{aid}.json").write_text("{}", encoding="utf-8")
                (rt / "sandboxie").mkdir(parents=True, exist_ok=True)
                (rt / "sandboxie" / f"{aid}.ini").write_text("[Box]\n", encoding="utf-8")
                (rt / "logs").mkdir(parents=True, exist_ok=True)
                (rt / "logs" / f"mihomo-{aid}.log").write_text("log\n", encoding="utf-8")

            with patch("claude_iso.profile_ops.detect_sandboxie", return_value={"installed": False, "start_exe": ""}), patch(
                "claude_iso.profile_ops.stop_mihomo", return_value=True
            ), patch("claude_iso.monitor.snapshot_processes", return_value={}):
                purge_res = purge_account_local_data(acc2, app_cfg.global_cfg, store)

            self.assertGreaterEqual(purge_res["removed_count"], 5)
            self.assertFalse((rt / "profiles" / "acc2").exists())
            self.assertFalse((rt / "mihomo" / "acc2").exists())
            self.assertFalse((rt / "state" / "acc2.json").exists())
            self.assertFalse((rt / "sandboxie" / "acc2.ini").exists())
            self.assertFalse((rt / "logs" / "mihomo-acc2.log").exists())
            # acc1 的全部本地文件必须完好无损
            self.assertTrue((rt / "profiles" / "acc1" / "edge" / "Cookies").is_file())
            self.assertTrue((rt / "mihomo" / "acc1" / "config.yaml").is_file())
            self.assertTrue((rt / "state" / "acc1.json").is_file())

            # 删除配置并同步清理 ACC2_* 密钥，同时保留 ACC1_* 密钥
            delete_account_profile(cfg_path, sec_path, "acc2", remove_secrets=True)
            sec_after = sec_path.read_text(encoding="utf-8")
            self.assertNotIn("ACC2_EXIT_SERVER=", sec_after)
            self.assertNotIn("ACC2_RELAY_SERVER=", sec_after)
            self.assertIn("ACC1_EXIT_SERVER=", sec_after)
            self.assertIn("ACC1_RELAY_SERVER=", sec_after)
            reloaded = load_config(config_path=cfg_path, secrets_path=sec_path)
            self.assertEqual(list(reloaded.accounts.keys()), ["acc1"])

    def test_v143_cdp_wfp_source_pool_and_idle_timeout_keepalive(self) -> None:
        import base64
        import hashlib
        import socket
        import threading

        from claude_iso.cdp_guard import (
            WS_GUID,
            _read_ws_frame,
            _ws_handshake,
            cdp_client_port_range,
        )

        # 1) 每账号独立 32 端口源端口段不冲突且避开 Windows 50000-50059 保留段
        r1 = cdp_client_port_range(37891)
        r2 = cdp_client_port_range(37892)
        self.assertEqual(r1, (56640, 56671))
        self.assertEqual(r2, (56680, 56711))
        self.assertGreater(r2[0], r1[1])

        # 2) _ws_handshake 绑定指定源端口段 + 空闲超时抛出 TimeoutError 而非断线返回 None
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        observed_peer_port: list[int] = []
        done_evt = threading.Event()

        def _ws_idle_server() -> None:
            conn, addr = srv.accept()
            try:
                observed_peer_port.append(addr[1])
                req = conn.recv(4096).decode("latin-1")
                sec_key = ""
                for line in req.splitlines():
                    if line.lower().startswith("sec-websocket-key:"):
                        sec_key = line.split(":", 1)[1].strip()
                accept = base64.b64encode(hashlib.sha1((sec_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                done_evt.wait(timeout=2.0)
            finally:
                conn.close()
                srv.close()

        th = threading.Thread(target=_ws_idle_server, daemon=True)
        th.start()
        cli_sock = _ws_handshake(f"ws://127.0.0.1:{port}/devtools/browser/test", timeout=2.0, src_range=(59410, 59417))
        try:
            cli_sock.settimeout(0.15)
            with self.assertRaises((TimeoutError, socket.timeout)):
                _read_ws_frame(cli_sock)
        finally:
            done_evt.set()
            cli_sock.close()
        th.join(timeout=2.0)
        self.assertEqual(len(observed_peer_port), 1)
        self.assertTrue(59410 <= observed_peer_port[0] <= 59417)

    def test_v144_case_insensitive_isolation_uniqueness_and_strict_wfp_whitelist(self) -> None:
        from unittest.mock import patch

        from claude_iso.config import ConfigError
        from claude_iso.sandboxie import verify_sandboxie_wfp_rules

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)

            # 1) 账号 ID 仅大小写不同（acc1 vs Acc1）在 Windows 下会共用目录与沙盒，必须拒绝
            raw_ci = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            acc2_copy = dict(raw_ci["accounts"].pop("acc2"))
            raw_ci["accounts"]["Acc1"] = acc2_copy
            bad_ci_cfg = tmp / "bad_ci.yaml"
            bad_ci_cfg.write_text(yaml.safe_dump(raw_ci, sort_keys=False), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path=bad_ci_cfg, secrets_path=sec_path)

            # 2) 不同账号显式配置了重名 sandbox_name（不区分大小写）必须拒绝
            raw_sb = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw_sb["accounts"]["acc1"]["sandbox_name"] = "SharedBox"
            raw_sb["accounts"]["acc2"]["sandbox_name"] = "sharedbox"
            bad_sb_cfg = tmp / "bad_sb.yaml"
            bad_sb_cfg.write_text(yaml.safe_dump(raw_sb, sort_keys=False), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path=bad_sb_cfg, secrets_path=sec_path)

            # 3) WFP 核验遇到多出预期外的 Allow 规则必须失败，仅精确命中白名单时才通过
            fake_ini = tmp / "SbieIni.exe"
            fake_ini.write_text("stub", encoding="utf-8")

            class _FakeRes:
                def __init__(self, out: str) -> None:
                    self.returncode = 0
                    self.stdout = out
                    self.stderr = ""

            def _run_with_extra_allow(cmd, **kwargs):
                if cmd[1:4] == ["query", "GlobalSettings", "NetworkEnableWFP"]:
                    return _FakeRes("y\n")
                return _FakeRes(
                    "*,Allow;Address=127.0.0.1;Port=17891;Protocol=TCP\n"
                    "*,Allow;Address=127.0.0.1;Port=56640-56671;Protocol=TCP\n"
                    "*,Allow;Address=8.8.8.8;Port=443;Protocol=TCP\n"
                    "*,Block\n"
                )

            with patch("claude_iso.sandboxie.subprocess.run", side_effect=_run_with_extra_allow):
                bad_wfp = verify_sandboxie_wfp_rules("ClaudeIso_acc1", fake_ini, 17891, expected_cdp_port=37891)
            self.assertFalse(bad_wfp["ok"])
            self.assertIn("预期外", bad_wfp["reason"])

            def _run_exact_whitelist(cmd, **kwargs):
                if cmd[1:4] == ["query", "GlobalSettings", "NetworkEnableWFP"]:
                    return _FakeRes("y\n")
                return _FakeRes(
                    "*,Allow;Address=127.0.0.1;Port=17891;Protocol=TCP\n"
                    "*,Allow;Address=127.0.0.1;Port=56640-56671;Protocol=TCP\n"
                    "*,Block\n"
                )

            with patch("claude_iso.sandboxie.subprocess.run", side_effect=_run_exact_whitelist):
                ok_wfp = verify_sandboxie_wfp_rules("ClaudeIso_acc1", fake_ini, 17891, expected_cdp_port=37891)
            self.assertTrue(ok_wfp["ok"])

    def test_v145_hyphenated_account_id_env_prefix_and_collision(self) -> None:
        from claude_iso.config import ConfigError, account_env_prefix
        from claude_iso.config_editor import (
            delete_account_profile,
            read_account_secret_values,
            save_account_profile,
        )

        self.assertEqual(account_env_prefix("us-east"), "US_EAST")
        self.assertEqual(account_env_prefix("2nd-pro"), "ACC_2ND_PRO")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)

            # 1) 含连字符账号名保存、加载、读取与删除均可正确解析 secrets.env
            save_account_profile(
                cfg_path,
                sec_path,
                "us-east",
                {
                    "display_name": "美东节点",
                    "enabled": True,
                    "mihomo_port": 17899,
                    "controller_port": 27899,
                    "expected_exit_ip": "198.51.100.88",
                    "expected_country": "US",
                    "strict_ip_lock": True,
                    "use_relay": False,
                    "relay_type": "http",
                    "relay_port": 7897,
                    "exit_type": "socks5",
                    "exit_port": 1080,
                },
                {
                    "relay_server": "127.0.0.1",
                    "exit_server": "198.51.100.88",
                    "exit_user": "user_hyphen",
                    "exit_pass": "pass_hyphen",
                },
            )
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc = app_cfg.get_account("us-east")
            acc.ensure_secrets_ready()
            self.assertEqual(acc.exit_proxy["server"], "198.51.100.88")
            self.assertEqual(acc.exit_proxy["username"], "user_hyphen")
            self.assertEqual(acc.exit_proxy["password"], "pass_hyphen")
            sec_read = read_account_secret_values("us-east", sec_path)
            self.assertEqual(sec_read["exit_pass"], "pass_hyphen")

            # 2) us-east 与 us_east 映射到相同环境变量前缀，必须被拒绝防密钥覆盖
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            dup = dict(raw["accounts"]["us-east"])
            dup["mihomo_port"] = 17900
            dup["controller_port"] = 27900
            dup["cdp_port"] = 37900
            dup["sandbox_name"] = "ClaudeIso_us_east"
            raw["accounts"]["us_east"] = dup
            bad_cfg = tmp / "bad_prefix.yaml"
            bad_cfg.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path=bad_cfg, secrets_path=sec_path)

            # 3) 删除 us-east 并清理密钥时应精确清除 US_EAST_* 键
            delete_account_profile(cfg_path, sec_path, "us-east", remove_secrets=True)
            sec_after = sec_path.read_text(encoding="utf-8")
            self.assertNotIn("US_EAST_EXIT_PASS=", sec_after)
            self.assertIn("ACC1_EXIT_PASS=", sec_after)

    def test_v145_native_claude_code_not_killed_as_sandbox_escape(self) -> None:
        from claude_iso.monitor import ProcInfo, audit_account_connections

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            state = {
                "mihomo": {"pid": 1000, "port": 17891},
                "apps": [
                    {"kind": "chrome_webapp", "pid": 2001, "sandbox_active": True, "sandbox_pids": [2001]},
                    {"kind": "claude_code_native", "pid": 3001, "sandbox_active": False},
                ],
            }
            procs = {
                1000: ProcInfo(pid=1000, ppid=1, name="mihomo.exe", cmdline="mihomo.exe"),
                2001: ProcInfo(pid=2001, ppid=1, name="chrome.exe", cmdline="chrome.exe"),
                3001: ProcInfo(pid=3001, ppid=1, name="cmd.exe", cmdline="cmd.exe /k claude"),
                3002: ProcInfo(pid=3002, ppid=3001, name="node.exe", cmdline="node.exe claude"),
            }
            # 沙盒内只有 2001 (chrome.exe)，原生 Claude Code (3001/3002) 不在沙盒内不应误判逃逸
            audit = audit_account_connections(
                acc1,
                app_cfg.global_cfg,
                state,
                {"running": True, "pid": 1000, "port": 17891},
                [],
                procs,
                sandbox_box_pids={2001},
            )
            self.assertEqual(audit.sandbox_escape_pids, [])
            self.assertTrue(audit.sandbox_verified)

            # 若真正要求入沙盒的 chrome.exe (2002) 逃出沙盒，仍必须触发 SANDBOX_ESCAPE
            procs[2002] = ProcInfo(
                pid=2002,
                ppid=2001,
                name="chrome.exe",
                cmdline=f"chrome.exe --user-data-dir={app_cfg.global_cfg.runtime_dir / 'profiles' / 'acc1' / 'chrome'}",
            )
            audit2 = audit_account_connections(
                acc1,
                app_cfg.global_cfg,
                state,
                {"running": True, "pid": 1000, "port": 17891},
                [],
                procs,
                sandbox_box_pids={2001},
            )
            self.assertEqual(audit2.sandbox_escape_pids, [2002])
            self.assertTrue(audit2.has_critical_leak)

    def test_v145_sandboxie_closed_file_path_read_isolation(self) -> None:
        from claude_iso.sandboxie import build_sandboxie_entries

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            rt = app_cfg.global_cfg.runtime_dir
            (rt / "profiles" / "acc1").mkdir(parents=True, exist_ok=True)
            (rt / "profiles" / "acc3").mkdir(parents=True, exist_ok=True)

            _, entries = build_sandboxie_entries(
                acc1,
                app_cfg.global_cfg,
                other_account_ids=list(app_cfg.accounts.keys()),
            )
            closed_vals = [val for key, val, _ in entries if key == "ClosedFilePath"]
            self.assertIn(r"%USERPROFILE%\.ssh", closed_vals)
            self.assertIn(str((rt / "state").resolve()), closed_vals)
            self.assertIn(str((rt / "profiles" / "acc2").resolve()), closed_vals)
            self.assertIn(str((rt / "profiles" / "acc3").resolve()), closed_vals)
            # 绝不可封禁父目录 runtime/profiles 或当前账号自身目录
            self.assertNotIn(str((rt / "profiles").resolve()), closed_vals)
            self.assertNotIn(str((rt / "profiles" / "acc1").resolve()), closed_vals)

    def test_v145_verifier_403_block_and_unsupported_region_gate(self) -> None:
        import urllib.error
        from unittest.mock import patch

        from claude_iso.verifier import probe_claude_endpoints, verify_account_egress

        # 1) claude.ai 返回 HTTP 403 必须判为 ok=False + blocked=True；api.anthropic.com 401 保持 ok=True
        class _FakeOpener:
            def open(self, req, timeout=8.0):
                url = req.full_url
                if "claude.ai" in url:
                    raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)

        with patch("claude_iso.verifier._build_strict_proxy_opener", return_value=_FakeOpener()):
            rep = probe_claude_endpoints("http://127.0.0.1:17891")
        self.assertFalse(rep["claude.ai"]["ok"])
        self.assertTrue(rep["claude.ai"].get("blocked"))
        self.assertEqual(rep["claude.ai"]["code"], 403)
        self.assertTrue(rep["api.anthropic.com"]["ok"])

        # 2) 出口国家命中 Claude 不支持地区（如 CN / HK）时，即使 IP 匹配也必须拦截启动
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc1"].pop("expected_country", None)
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            fake_trace = ({"ip": "203.0.113.11", "loc": "HK", "colo": "HKG", "warp": "off"}, "https://1.1.1.1/cdn-cgi/trace", 42)
            with patch("claude_iso.verifier.is_tcp_port_open", return_value=True), patch(
                "claude_iso.verifier.fetch_cloudflare_trace", return_value=fake_trace
            ):
                blocked = verify_account_egress(acc1, app_cfg.global_cfg, force_skip_lock=False)
                skipped = verify_account_egress(acc1, app_cfg.global_cfg, force_skip_lock=True)
            self.assertFalse(blocked.ok)
            self.assertIn("不支持地区", blocked.reason)
            self.assertTrue(skipped.ok)

    def test_v145_win32_iphlpapi_cli_watchdog_quota_and_gui_state_dedupe(self) -> None:
        import os
        from unittest.mock import patch

        from claude_iso.monitor import _collect_connections_win32, collect_all_audits

        # 1) Windows 原生 iphlpapi.dll 零 fork 连接采集可正常返回当前系统套接字
        if os.name == "nt":
            conns = _collect_connections_win32()
            self.assertIsNotNone(conns)
            self.assertGreater(len(conns), 0)
            self.assertTrue(any(c.proto == "TCP" for c in conns))

        # 2) CLI 周期巡检 collect_all_audits(verify_running_ip=True) 默认不刷第三方纯净度/服务探测配额
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            captured_kwargs: list[dict[str, object]] = []

            def _fake_verify(acc, g, **kwargs):
                captured_kwargs.append(dict(kwargs))
                return None

            with patch("claude_iso.monitor.get_mihomo_status", return_value={"running": True, "pid": 1234, "port": 17891}), patch(
                "claude_iso.monitor.collect_netstat_connections", return_value=[]
            ), patch("claude_iso.monitor.snapshot_processes", return_value={}), patch(
                "claude_iso.monitor.fetch_mihomo_controller_snapshot", return_value={}
            ), patch("claude_iso.monitor.verify_account_egress", side_effect=_fake_verify):
                collect_all_audits(app_cfg, store, verify_running_ip=True, enforce_kill=False)
            self.assertTrue(captured_kwargs)
            self.assertFalse(captured_kwargs[0].get("include_purity", True))
            self.assertFalse(captured_kwargs[0].get("include_services", True))

        # 3) GUI _push_state 相同状态去重 + 归档列表 mtime 缓存
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication
        from claude_iso.gui import DesktopBridge

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            bridge = DesktopBridge(
                parent_window=None,
                config_path=cfg_path,
                secrets_path=sec_path,
                auto_monitor=False,
            )
            emitted_states: list[str] = []
            bridge.stateUpdated.connect(lambda s: emitted_states.append(s))
            bridge._push_state()
            bridge._push_state()
            app.processEvents()
            self.assertEqual(len(emitted_states), 1)
            bridge._push_state(force=True)
            app.processEvents()
            self.assertEqual(len(emitted_states), 2)
            bridge.shutdown()
            app.processEvents()

    def test_v151_neutral_trace_no_custom_ua_and_parallel_verify(self) -> None:
        from unittest.mock import patch

        from claude_iso.verifier import (
            _NEUTRAL_HTTP_UA,
            fetch_cloudflare_trace,
            select_safe_trace_urls,
            verify_account_egress,
        )

        # 1) 默认过滤掉 claude.ai/anthropic.com，防止高频看门狗主动打向 claude.ai
        filtered = select_safe_trace_urls(
            ["https://claude.ai/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"],
            allow_claude=False,
        )
        self.assertEqual(filtered, ("https://www.cloudflare.com/cdn-cgi/trace",))
        fallback = select_safe_trace_urls(["https://claude.ai/cdn-cgi/trace"], allow_claude=False)
        self.assertTrue(all("claude.ai" not in u for u in fallback))
        self.assertIn("https://1.1.1.1/cdn-cgi/trace", fallback)

        # 2) Trace 请求头不得包含 claude-iso-verifier 自定义脚本 UA
        seen_headers: list[dict[str, str]] = []

        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.close()

        class _FakeOpener:
            def open(self, req, timeout=5.0):
                seen_headers.append(dict(req.header_items()))
                return _FakeResp(b"ip=203.0.113.11\nloc=US\ncolo=LAX\nwarp=off\n")

        with patch("claude_iso.verifier._build_strict_proxy_opener", return_value=_FakeOpener()):
            parsed, _, _ = fetch_cloudflare_trace("http://127.0.0.1:17891", ["https://1.1.1.1/cdn-cgi/trace"])
        self.assertEqual(parsed["ip"], "203.0.113.11")
        ua = seen_headers[0].get("User-agent") or seen_headers[0].get("User-Agent") or ""
        self.assertNotIn("claude-iso-verifier", ua)
        self.assertEqual(ua, _NEUTRAL_HTTP_UA)

        # 3) verify_account_egress 默认绝不把 claude.ai 传给 fetch_cloudflare_trace
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["global"]["trace_urls"] = [
                "https://claude.ai/cdn-cgi/trace",
                "https://1.1.1.1/cdn-cgi/trace",
            ]
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            captured_urls: list[tuple[str, ...]] = []

            def _fake_trace(proxy_url, trace_urls, timeout_sec=12.0):
                captured_urls.append(tuple(trace_urls))
                return ({"ip": "203.0.113.11", "loc": "US", "colo": "LAX", "warp": "off"}, trace_urls[0], 35)

            with patch("claude_iso.verifier.is_tcp_port_open", return_value=True), patch(
                "claude_iso.verifier.fetch_cloudflare_trace", side_effect=_fake_trace
            ):
                res = verify_account_egress(acc1, app_cfg.global_cfg)
            self.assertTrue(res.ok)
            self.assertEqual(captured_urls[0], ("https://1.1.1.1/cdn-cgi/trace",))

    def test_v151_cdp_deferred_navigation_after_tz_override_and_error_check(self) -> None:
        from claude_iso.cdp_guard import CdpTimezoneGuard

        guard = CdpTimezoneGuard(
            "acc1",
            37891,
            "America/Los_Angeles",
            "en-US",
            deferred_url="https://claude.ai",
        )
        sent_cmds: list[dict] = []

        def _fake_send_frame(_sock, payload_text, opcode=0x1):
            sent_cmds.append(json.loads(payload_text))

        guard._send_frame = _fake_send_frame  # type: ignore[method-assign]
        # 1) 附着到 about:blank 页面 -> 仅发 Emulation 命令，此时尚未导航
        guard._handle_cdp_event(
            None,  # type: ignore[arg-type]
            {
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "S-1",
                    "targetInfo": {"type": "page", "url": "about:blank"},
                },
            },
            get_targets_id=99,
        )
        methods_before = [c["method"] for c in sent_cmds]
        self.assertIn("Emulation.setTimezoneOverride", methods_before)
        self.assertNotIn("Page.navigate", methods_before)

        # 2) 收到 setTimezoneOverride 成功回报后才触发 Page.navigate -> https://claude.ai
        tz_cmd = next(c for c in sent_cmds if c["method"] == "Emulation.setTimezoneOverride")
        guard._handle_cdp_event(None, {"id": tz_cmd["id"], "result": {}}, get_targets_id=99)  # type: ignore[arg-type]
        nav_cmds = [c for c in sent_cmds if c["method"] == "Page.navigate"]
        self.assertEqual(len(nav_cmds), 1)
        self.assertEqual(nav_cmds[0]["params"]["url"], "https://claude.ai")
        self.assertEqual(nav_cmds[0]["sessionId"], "S-1")
        self.assertEqual(guard.navigated_urls, ["https://claude.ai"])

        # 3) 若某 CDP 命令返回 error，应记录到 last_error
        guard._handle_cdp_event(
            None,  # type: ignore[arg-type]
            {"id": nav_cmds[0]["id"], "error": {"code": -32000, "message": "Invalid timezone"}},
            get_targets_id=99,
        )
        self.assertIn("Invalid timezone", guard.last_error or "")

    def test_v151_sandboxie_closed_paths_cli_tz_gate_and_push_state_dedupe(self) -> None:
        import os
        from argparse import Namespace
        from unittest.mock import patch

        from claude_iso.cli import _cmd_start
        from claude_iso.sandboxie import build_sandboxie_entries
        from claude_iso.utils import LauncherError

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")

            # 1) Sandboxie ClosedFilePath 覆盖 .claude.json / AnthropicClaude / archives / diagnostics / logs
            _, entries = build_sandboxie_entries(acc1, app_cfg.global_cfg, other_account_ids=["acc1", "acc2"])
            closed = {v for k, v, _ in entries if k == "ClosedFilePath"}
            self.assertIn(r"%USERPROFILE%\.claude.json", closed)
            self.assertIn(r"%LOCALAPPDATA%\AnthropicClaude", closed)
            self.assertIn(str((app_cfg.global_cfg.runtime_dir / "archives").resolve()), closed)
            self.assertIn(str((app_cfg.global_cfg.runtime_dir / "diagnostics").resolve()), closed)
            self.assertIn(str((app_cfg.global_cfg.runtime_dir / "logs").resolve()), closed)

            # 2) CLI 启动 Claude Desktop 在本机时区不匹配时必须拦截
            args = Namespace(
                config=str(cfg_path),
                secrets=str(sec_path),
                account="acc1",
                target="desktop",
                backend=None,
                workdir=None,
                url=None,
                extra_args=[],
                dry_run=False,
                force_skip_ip_check=False,
                force_skip_tz_check=False,
            )
            fake_tz = {
                "ok": False,
                "current_win_tz": "China Standard Time",
                "current_iana": "Asia/Shanghai",
                "expected_iana": "America/Los_Angeles",
                "expected_win_tz": "Pacific Standard Time",
            }
            with patch("claude_iso.cli.build_claude_desktop_spec", return_value=object()), patch(
                "claude_iso.cli.is_windows_tz_matching", return_value=fake_tz
            ):
                with self.assertRaises(LauncherError) as ctx:
                    _cmd_start(args)
            self.assertIn("拒绝启动 Claude Desktop", str(ctx.exception))

            # 3) GUI _push_state 即使 audited_at 每 3s 变化也绝不重复推送整包 stateUpdated，仅发 auditTicked
            os.environ["QT_QPA_PLATFORM"] = "offscreen"
            from PySide6.QtWidgets import QApplication
            from claude_iso.gui import DesktopBridge

            app = QApplication.instance() or QApplication([])
            bridge = DesktopBridge(
                parent_window=None,
                config_path=cfg_path,
                secrets_path=sec_path,
                auto_monitor=False,
            )
            emitted_states: list[str] = []
            emitted_ticks: list[str] = []
            bridge.stateUpdated.connect(lambda s: emitted_states.append(s))
            bridge.auditTicked.connect(lambda t: emitted_ticks.append(t))

            bridge._audited_at = "23:00:01"
            bridge._push_state()
            bridge._audited_at = "23:00:04"
            bridge._push_state()
            bridge._audited_at = "23:00:07"
            bridge._push_state()
            app.processEvents()

            self.assertEqual(len(emitted_states), 1)
            self.assertEqual(emitted_ticks, ["23:00:04", "23:00:07"])
            bridge.shutdown()
            app.processEvents()

    def test_v152_archive_prefix_isolation_duplicate_ip_frozen_updater_and_multi_ip(self) -> None:
        import sys
        import zipfile
        from unittest.mock import patch

        from claude_iso.profile_ops import list_profile_archives, restore_profile_archive
        from claude_iso.updater import perform_one_click_update

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_path, sec_path = _write_sample_project(tmp)
            app_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            acc1 = app_cfg.get_account("acc1")
            store = StateStore(app_cfg.global_cfg.runtime_dir)

            # 1) 归档严格归属：acc1 绝不可列出或恢复 acc1-test 的归档包
            arch_dir = app_cfg.global_cfg.runtime_dir / "archives"
            arch_dir.mkdir(parents=True, exist_ok=True)
            own_zip = arch_dir / "acc1-20261130-110000.zip"
            other_zip = arch_dir / "acc1-test-20261130-110001.zip"
            for zp, content in ((own_zip, "own"), (other_zip, "other")):
                with zipfile.ZipFile(zp, "w") as zf:
                    zf.writestr("chrome/Default/Cookies", content)

            acc1_archives = list_profile_archives("acc1", app_cfg.global_cfg)
            self.assertEqual([a["name"] for a in acc1_archives], ["acc1-20261130-110000.zip"])
            with self.assertRaises(ConfigError) as ctx_arch:
                restore_profile_archive(acc1, app_cfg.global_cfg, store, "acc1-test-20261130-110001.zip")
            self.assertIn("不属于账号 acc1", str(ctx_arch.exception))

            # 2) 跨账号重复真实出口 IP 强拦截；同 /24 不同 IP 给出告警；占位网段允许复用
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            raw["accounts"]["acc1"]["expected_exit_ip"] = "45.67.89.10"
            raw["accounts"]["acc2"]["expected_exit_ip"] = "45.67.89.10"
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx_ip:
                load_config(config_path=cfg_path, secrets_path=sec_path)
            self.assertIn("出口 IP 冲突", str(ctx_ip.exception))

            raw["accounts"]["acc2"]["expected_exit_ip"] = "45.67.89.20"
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            same_subnet_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            self.assertTrue(any("/24" in w for w in same_subnet_cfg.warnings))

            # 3) Docker 与 WSL2 传递完整多 IP 锁集合
            raw["accounts"]["acc1"]["expected_exit_ip"] = ["45.67.89.10", "45.67.90.11"]
            raw["accounts"]["acc2"]["expected_exit_ip"] = ["45.67.91.20", "45.67.92.21"]
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            multi_cfg = load_config(config_path=cfg_path, secrets_path=sec_path)
            dk_spec = build_claude_code_docker_spec(multi_cfg.get_account("acc1"), multi_cfg.global_cfg, dry_run=True)
            self.assertIn("CLAUDE_ISO_EXPECTED_IPS=45.67.89.10,45.67.90.11", " ".join(dk_spec.command))
            wsl_spec = build_claude_code_wsl_spec(multi_cfg.get_account("acc2"), multi_cfg.global_cfg, dry_run=True)
            self.assertIn(",45.67.91.20,45.67.92.21,", " ".join(wsl_spec.command))

            # 4) 冻结便携版更新器绝不覆盖源码假成功，应明确返回 is_frozen=True 并引导 Releases
            fake_info = {
                "ok": True,
                "has_update": True,
                "mode": "archive",
                "repo": "Sealkeeper/claude-safe-iso",
                "current_version": "1.5.1",
                "latest_version": "1.5.2",
                "current_commit": "",
                "latest_commit": "",
                "release_url": "https://github.com/Sealkeeper/claude-safe-iso/releases/tag/v1.5.2",
                "download_url": "https://example.invalid/src.zip",
                "message": "new version",
            }
            with patch("claude_iso.updater.check_for_updates", return_value=fake_info), patch.object(
                sys, "frozen", True, create=True
            ):
                upd_res = perform_one_click_update(base_dir=tmp)
            self.assertFalse(upd_res["ok"])
            self.assertFalse(upd_res["updated"])
            self.assertTrue(upd_res.get("is_frozen"))
            self.assertIn("GitHub Releases", upd_res["message"])


if __name__ == "__main__":
    unittest.main()
