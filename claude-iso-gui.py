#!/usr/bin/env python3
"""Windows 本地多账号 Claude 隔离启动器 — 桌面客户端入口。"""

from __future__ import annotations

import argparse
from pathlib import Path

from claude_iso.gui import launch_gui


def main() -> int:
    parser = argparse.ArgumentParser(description="启动 Claude 多账号隔离桌面客户端")
    parser.add_argument("--config", help="自定义 accounts.yaml 路径")
    parser.add_argument("--secrets", help="自定义 secrets.env 路径")
    args = parser.parse_args()
    cfg = Path(args.config).resolve() if args.config else None
    sec = Path(args.secrets).resolve() if args.secrets else None
    return launch_gui(config_path=cfg, secrets_path=sec)


if __name__ == "__main__":
    raise SystemExit(main())
