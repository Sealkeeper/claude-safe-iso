# RUNBOOK

记录重大结构变更的意图与回滚办法。

| 时间 | 意图 | 回滚办法 |
| --- | --- | --- |
| 2026-11-28 | 初始化 Windows 本地多账号 Claude 隔离启动器（Python + PowerShell + Mihomo 链式代理 + 浏览器/Desktop/Docker/WSL2 启动器 + Cloudflare Trace 出口 IP 校验 + netstat 泄露监控与仪表盘） | 停止所有运行中实例（`python claude-iso.py stop --all`），删除新建目录与文件（`claude_iso/`、`config/`、`docker/`、`scripts/`、`tests/`、`runtime/`、`claude-iso.py`、`requirements.txt`、`README.md`、`.gitignore`）即可恢复空工作区。 |
| 2026-11-28 | 新增 PySide6 原生 Windows 桌面客户端界面（`claude_iso/gui.py`、`claude_iso/config_editor.py`、`claude-iso-gui.py`、`启动客户端.bat`），支持多账号卡片管理、模板与密钥分离可视化编辑、一键启动隔离环境与实时 Netstat 防漏监控面板 | 关闭客户端窗口，删除 `claude_iso/gui.py`、`claude_iso/config_editor.py`、`claude-iso-gui.py`、`启动客户端.bat` 并还原 `cli.py`/`scripts/claude-iso.ps1`/`requirements.txt`/`README.md` 即可退回纯 CLI 版本。 |
| 2026-11-28 | v0.2 风控与全端体验升级：新增出口 IP 纯净度/住宅评分与 Claude 连通测速、TUN Fake-IP (`198.18.0.0/15`) 防误报识别、Mihomo Controller 实时链路审计、Web App 无边框独立窗口 (`--app=https://claude.ai`)、本机轻量隔离 Claude Code 终端后端，以及 GUI 一键配置“复用本机代理第一跳” | 通过版本控制回退 `verifier.py`、`monitor.py`、`launchers.py`、`mihomo.py`、`config.py`、`gui.py`、`tests/test_core.py` 即可回到 v0.1 桌面客户端版本。 |
| 2026-11-28 | v0.3 桌面客户端界面全面重构：升级为 PySide6 `QtWebEngineView` + `QWebChannel` 现代桌面交互架构（`claude_iso/ui/index.html`、`app.css`、`app.js` + `claude_iso/gui.py` 桥接层），采用 Anthropic 暖深炭极简设计、左侧导航栏 + 4 张启动大卡片 + 底部可折叠日志抽屉 + 实时防漏与链路可视化面板 | 删除 `claude_iso/ui/` 目录并回退 `claude_iso/gui.py`、`claude_iso/__init__.py`、`tests/test_core.py` 即可恢复原纯 QtWidgets 界面。 |
| 2026-11-28 | v1.0.0 全端抗风控究极版升级（Sandboxie-Plus WFP 内核级沙盒硬隔离、主动 Kill Switch 与 30s IP 漂移看门狗、多源交叉 IP 纯净度与扣分明细、Chromium 原生 CDP 引擎级时区/语言覆写、Clash Verge Rev 一键节点导入与多中转自动故障转移池、Profile 一键洗白归档重置、打包 `bin/mihomo.exe` 与准备 Sandboxie-Plus 安装包）。 | 先执行 `python claude-iso.py stop --all`；删除新增模块 `claude_iso/sandboxie.py`、`claude_iso/cdp_guard.py`、`claude_iso/clash_import.py`、`claude_iso/profile_ops.py`、`bin/mihomo.exe`，并通过版本控制还原 `config.py`、`config_editor.py`、`mihomo.py`、`verifier.py`、`launchers.py`、`monitor.py`、`cli.py`、`gui.py`、`utils.py`、`ui/`、`tests/test_core.py` 即可退回 v0.3.0。 |
| 2026-11-28 | v1.1.0 桌面端日常使用体验全面增强：新增住宅代理串一键解析、一键试连自动锁定真实出口 IP 与地理时区、智能未就绪引导条 + Toast 右上角去重防遮挡、系统托盘最小化常驻守护、时区提示分级降噪与一键对齐、本机真实系统代理端口自动探测、多账号专属色标同步 Sandboxie WFP 窗口边框。 | 回退 `claude_iso/` 下本次改动文件与 `claude_iso/ui/`、`tests/test_core.py` 即可退回 v1.0.0。 |
| 2026-11-28 | 初始化 Git 仓库、补充 MIT `LICENSE`、脱敏示例测试域名并开源发布至公开仓库 `Sealkeeper/claude-safe-iso`（`v1.1.0`）。 | 如需撤回公开状态，可在 GitHub 仓库 Settings 中改为 Private 或删除远程仓库，并删除本地 `.git` 目录即可。 |
