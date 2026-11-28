#!/usr/bin/env python3
"""Windows 本地多账号 Claude 隔离启动器根目录入口脚本。"""

import sys
from claude_iso.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
