# Windows 本地多账号 Claude 隔离启动器 PowerShell 入口（兼容 PowerShell 5.1 / 7+）
# 示例：
#   .\scripts\claude-iso.ps1 init
#   .\scripts\claude-iso.ps1 start acc1 chrome
#   .\scripts\claude-iso.ps1 start acc1 desktop
#   .\scripts\claude-iso.ps1 start acc1 code --backend docker
#   .\scripts\claude-iso.ps1 start acc2 code --backend wsl
#   .\scripts\claude-iso.ps1 monitor --interval 3

# 使用自动变量 $args 原样透传 --config / --dry-run 等参数，避免 PowerShell 参数绑定拦截
$PassThruArgs = @($args)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$EntryPy = Join-Path $ProjectRoot "claude-iso.py"

function Resolve-PythonExe {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) { return $py.Source }
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) { return $pyLauncher.Source }
    throw "未找到 Python，请先安装 Python 3.11+ 并加入 PATH。"
}

function Invoke-ClaudeIso {
    param([string[]]$CliArgs)
    $pythonExe = Resolve-PythonExe
    Push-Location $ProjectRoot
    try {
        if ($pythonExe -match "py\.exe$") {
            & $pythonExe -3 $EntryPy @CliArgs
        } else {
            & $pythonExe $EntryPy @CliArgs
        }
    } finally {
        Pop-Location
    }
    exit $LASTEXITCODE
}

if ($PassThruArgs -and $PassThruArgs.Count -gt 0) {
    Invoke-ClaudeIso -CliArgs $PassThruArgs
}

# 无参数时进入交互式快捷菜单
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Claude 多账号隔离启动器 (Mihomo 链式版)" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "0) 打开桌面图形客户端 (gui)"
Write-Host "1) 初始化本地配置与密钥文件 (init)"
Write-Host "2) 校验多账号配置与密钥分离 (validate)"
Write-Host "3) 一键启动账号隔离环境 (start)"
Write-Host "4) 启动前出口 IP 锁死自检 (check --auto-start)"
Write-Host "5) 查看当前状态与 Netstat 巡检 (status)"
Write-Host "6) 启动实时防漏监控仪表盘 (monitor --kill-switch)"
Write-Host "7) 停止指定/全部账号环境 (stop)"
Write-Host "8) 构建 Claude Code Docker 镜像 (build-docker)"
Write-Host "9) 列出本机 Clash Verge Rev 可导入节点 (import-clash --list)"
Write-Host "q) 退出"
Write-Host ""

$choice = Read-Host "请选择操作编号"
switch ($choice) {
    "0" { Invoke-ClaudeIso @("gui") }
    "1" { Invoke-ClaudeIso @("init") }
    "2" { Invoke-ClaudeIso @("validate") }
    "3" {
        $acc = Read-Host "输入账号 ID（如 acc1 / acc2）"
        $target = Read-Host "输入目标（chrome / edge / desktop / code / all）"
        $cliArgs = @("start", $acc, $target)
        if ($target -eq "code") {
            $backend = Read-Host "选择后端（docker / wsl，回车使用账号默认配置）"
            if ($backend) { $cliArgs += @("--backend", $backend) }
            $wd = Read-Host "输入挂载项目目录（回车使用默认目录）"
            if ($wd) { $cliArgs += @("--workdir", $wd) }
        }
        Invoke-ClaudeIso $cliArgs
    }
    "4" {
        $acc = Read-Host "输入账号 ID（留空检测全部账号）"
        if ($acc) {
            Invoke-ClaudeIso @("check", $acc, "--auto-start")
        } else {
            Invoke-ClaudeIso @("check", "--all", "--auto-start")
        }
    }
    "5" { Invoke-ClaudeIso @("status") }
    "6" { Invoke-ClaudeIso @("monitor", "--interval", "3", "--verify-ip-every", "30", "--kill-switch") }
    "7" {
        $acc = Read-Host "输入要停止的账号 ID（留空停止全部账号）"
        if ($acc) {
            Invoke-ClaudeIso @("stop", $acc)
        } else {
            Invoke-ClaudeIso @("stop", "--all")
        }
    }
    "8" { Invoke-ClaudeIso @("build-docker") }
    "9" { Invoke-ClaudeIso @("import-clash", "--list") }
    default { exit 0 }
}
