# Claude Safe Iso (`claude-safe-iso`) — Windows 多账号安全隔离客户端

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#)

轻量、开源、可审计的 Windows 本地多账号隔离启动器（`v1.1.0`），为每个账号（`acc1` / `acc2` / `acc3`...）提供独立 **Mihomo 链式代理实例（多中转故障转移池 → 静态住宅出口）**、**Sandboxie-Plus WFP 内核级沙盒硬隔离**、**Chromium 原生 CDP 引擎级时区/语言覆写**、**多源交叉 IP 纯净度与扣分明细**、**主动 Kill Switch + 30s IP 漂移看门狗**、**住宅代理串一键解析与自动锁 IP/时区**，以及 **系统托盘常驻守护**。

## 核心亮点（v1.1.0）

- **Sandboxie-Plus WFP 内核级硬隔离 (`sandboxie.py`)**：自动识别本机 Sandboxie-Plus，生成 `NetworkEnableWFP=y` 白名单（仅放行本账号 `127.0.0.1:<mihomo_port>` 与本地 CDP 回环端口，内核级阻断一切公网直连 TCP/UDP、WebRTC STUN/TURN 与 QUIC），未安装时在 `auto` 模式下平滑降级为进程级软隔离。
- **Chromium 原生 CDP 时区/语言覆写 (`cdp_guard.py`)**：通过回环 CDP (`Emulation.setTimezoneOverride` / `Emulation.setLocaleOverride`) 原生覆写每个账号浏览器实例的时区与语言，**绝不发送 `Runtime.enable`**，不注入易触发风控的 JS 原型篡改扩展；也可随时在配置页一键关闭。
- **多源交叉 IP 纯净度体检 (`verifier.py`)**：并发且严格经由账号代理请求 `api.ipapi.is`、`ipinfo.io`、`ip-api.com`（兜底 `ipwho.is`），输出 `A/B/C/D` 分级、双 ISP 住宅识别、国家共识与可点击展开的逐项扣分明细。
- **主动 Kill Switch + 30s IP 看门狗 (`monitor.py`, `gui.py`)**：发现 `PUBLIC_TCP_DIRECT`、`PUBLIC_UDP_DIRECT` 或运行中出口 IP 漂移时，按策略执行 `stop_mihomo` / `kill_all` / `alert_only`。
- **Clash Verge Rev 一键脱敏导入 & 多中转故障转移池 (`clash_import.py`, `mihomo.py`)**：一键从本机 Clash Verge Rev 节点池导入为主中转 / 备用池 (`fallback` / `url-test`) / 静态出口，完整保留 `plugin-opts` / TLS 字段并自动分离密码进 `config/secrets.env`。
- **新 IP 10 秒零手填 & 极致桌面体验 (`gui.py`, `ui/`)**：
  - 住宅代理串一键拆分（支持 `host:port:user:pass`、`user:pass@host:port`、`socks5://...`、`http(s)://...`）+ **「保存并自动锁定 IP/时区」**；
  - 自动探测本机活跃系统代理端口作为第一跳转发快捷预设；
  - 关闭窗口最小化到 Windows 系统托盘持续守护；
  - 多账号专属色标（同步渲染到 Sandboxie WFP 窗口边框 `BorderColor`）；
  - Profile **一键洗白换机**（自动压缩归档至 `runtime/archives/*.zip`，支持随时一键回滚）。

## 快速命令示例（v1.0 新增）

```powershell
# 1. 列出并一键脱敏导入 Clash Verge Rev 节点
python claude-iso.py import-clash --list
python claude-iso.py import-clash --account acc1 --profile-file <file.yaml> --index 0 --role fallback

# 2. 查看或应用 Sandboxie-Plus WFP 沙盒配置
python claude-iso.py sandbox-config acc1
python claude-iso.py sandbox-config acc1 --apply

# 3. 实时防漏监控并开启主动 Kill Switch + 30s IP 复核
python claude-iso.py monitor --interval 3 --verify-ip-every 30 --kill-switch

# 4. 一键洗白换机（自动 zip 归档后重建）与历史恢复
python claude-iso.py reset-profile acc1 --yes
python claude-iso.py reset-profile acc1 --list-archives
```

## 核心架构

```text
[acc1 Chrome / Edge / Claude Desktop / Docker / WSL2]
        │  独立数据目录 + 强制代理 + 禁用非代理 WebRTC UDP / QUIC + TZ/Lang
        ▼
[独立 Mihomo 实例 127.0.0.1:17891]  (rules: 仅 MATCH -> CHAIN-acc1，零 DIRECT 回落)
        │  第一跳：relay-acc1 (SS / Trojan / VLESS / VMess / ...)
        ▼
[静态住宅出口 exit-acc1 (HTTP / SOCKS5, dialer-proxy: relay-acc1)]
        │  启动前强制请求 Cloudflare Trace 校验 ip == expected_exit_ip
        ▼
[Internet / Claude]
```

## 目录结构

- `config/accounts.example.yaml`：多账号配置模板（不含真实密码）
- `config/secrets.example.env`：真实节点地址与密码模板（运行 `init` 后生成被 `.gitignore` 忽略的 `config/accounts.yaml` 与 `config/secrets.env`）
- `claude_iso/`：Python 核心引擎（`config.py`、`mihomo.py`、`verifier.py`、`launchers.py`、`monitor.py`、`cli.py`）
- `docker/claude-code/`：独立 Claude Code Docker 容器镜像与启动前防漏入口脚本
- `scripts/claude-iso.ps1`：Windows PowerShell 5.1/7+ 一键入口与交互菜单
- `claude-iso.py`：根目录直接 CLI 入口

## 快速开始

### 方式一：直接打开 Windows 桌面客户端（推荐）

双击项目根目录 [启动客户端.bat](启动客户端.bat) 或运行：

```powershell
python claude-iso-gui.py
```

首次启动会自动初始化 `config/accounts.yaml` 与 `config/secrets.env`，可在客户端内直接可视化维护多账号节点/密码（自动分离落盘）、一键启动 Chrome / Edge / Claude Desktop / Docker / WSL2 并实时查看 Netstat 防漏监控。

### 方式二：CLI / PowerShell 命令行

### 1. 准备依赖与 Mihomo

```powershell
pip install -r requirements.txt
```

将 Windows 版 Mihomo 放入项目 `./bin/mihomo.exe`，或在 `config/accounts.yaml` 的 `global.mihomo_bin` 中填入路径。

### 2. 初始化配置与密钥分离文件

```powershell
.\scripts\claude-iso.ps1 init
```

编辑生成的本地文件（均已被 `.gitignore` 忽略）：
- `config/secrets.env`：填入各账号真实中转节点、静态住宅代理账号密码
- `config/accounts.yaml`：填入各账号锁死的 `expected_exit_ip`、时区与本地应用路径

校验配置与端口唯一性：

```powershell
.\scripts\claude-iso.ps1 validate
```

### 3. 启动前防漏自检（Cloudflare Trace 出口 IP 锁死）

```powershell
.\scripts\claude-iso.ps1 check acc1 --auto-start
```

当实际出口 IP 与 `expected_exit_ip` 不一致时，启动器会**直接拒绝启动任何应用**。

### 4. 按账号一键启动隔离环境

```powershell
# 启动独立 Chrome / Edge（隔离 --user-data-dir、代理、禁用非代理 WebRTC UDP 与 QUIC、en-US）
.\scripts\claude-iso.ps1 start acc1 chrome
.\scripts\claude-iso.ps1 start acc2 edge

# 启动独立 Windows 原生 Claude Desktop（独立 --user-data-dir / APPDATA / 代理端口）
.\scripts\claude-iso.ps1 start acc1 desktop

# 构建并启动独立 Docker 容器版 Claude Code（强制走 host.docker.internal:<port>）
.\scripts\claude-iso.ps1 build-docker
.\scripts\claude-iso.ps1 start acc1 code --backend docker --workdir [TARGET_PATH]

# 启动独立 WSL2 实例版 Claude Code（每账号独立 distro，如 claude-acc2）
.\scripts\claude-iso.ps1 start acc2 code --backend wsl

# 仅预览生成的启动命令与隔离参数（不实际执行）
.\scripts\claude-iso.ps1 start acc1 chrome --dry-run
```

> 独立 WSL2 发行版创建参考：`wsl --import claude-acc2 C:\WSL\claude-acc2 [TARGET_PATH]\ubuntu-rootfs.tar`。若 WSL2 为 NAT 模式，请在账号配置中设置 `allow_wsl_lan: true` 并放行 WSL 网卡访问对应代理端口；Windows 11 推荐在 `%USERPROFILE%\.wslconfig` 启用 `networkingMode=mirrored`。

### 5. 运行时 `netstat` 防漏巡检与实时终端仪表盘

```powershell
# 单次状态面板与公网直连 TCP / UDP 巡检（发现严重泄露返回退出码 2）
.\scripts\claude-iso.ps1 status

# 实时终端监控仪表盘（每 3 秒巡检 netstat，每 60 秒复核一次出口 IP）
.\scripts\claude-iso.ps1 monitor --interval 3 --verify-ip-every 60

# 停止指定账号或全部账号（自动清理含解析密钥的 runtime Mihomo 临时配置）
.\scripts\claude-iso.ps1 stop acc1
.\scripts\claude-iso.ps1 stop --all
```

## 安全与防漏说明

- **密钥隔离**：真实密码仅存于 `config/secrets.env`；`accounts.yaml` 中直接写明文密码会触发安全警告；`stop` 时默认删除 `runtime/mihomo/<acc>/config.yaml`。
- **零 DIRECT 回落**：生成的 Mihomo 配置规则仅为 `MATCH,CHAIN-<acc>`，通过 `dialer-proxy` 强绑定「中转 → 静态住宅」两跳链路。
- **浏览器防漏**：同时使用命令行参数（`--host-resolver-rules`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--disable-quic`）与 `Default/Preferences` 预写加固。
- **时区提示**：`TZ` 环境变量在 Docker、WSL2、Node 中原生生效；Windows 原生 Chrome/Edge 默认由回环 CDP 引擎级覆写时区（也可一键关闭），不注入易触发风控的 JS 原型篡改扩展。

## 开源许可与免责声明

- 本项目以 [MIT License](LICENSE) 开源，不包含任何代理节点、账号或第三方闭源程序；Mihomo 核心与 Sandboxie-Plus 请由用户按需自行获取。
- 本项目仅用于合法合规的本地多环境隔离、网络出站审计与隐私防漏研究，请遵守相关服务条款及当地法律法规。
