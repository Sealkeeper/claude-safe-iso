<#
.SYNOPSIS
    一键打包 Claude Safe 免 Python 便携版桌面客户端（Windows）。
.DESCRIPTION
    使用 PyInstaller 将 claude-iso-gui.py 与前端 UI、图标、示例配置、Mihomo 内核打包至
    dist\ClaudeSafe-Portable\，严格排除用户的 config/accounts.yaml、secrets.env 与 runtime 数据。
#>

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "[build] 检查 PyInstaller 环境..." -ForegroundColor Cyan
python -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[build] 未检测到 PyInstaller，正在自动安装..." -ForegroundColor Yellow
    python -m pip install --upgrade pyinstaller
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$WorkPath = Join-Path $ProjectRoot "build\pyinstaller"
$DistRoot = Join-Path $ProjectRoot "dist\ClaudeSafe-Portable"
if (Test-Path $DistRoot) { Remove-Item $DistRoot -Recurse -Force }
New-Item -ItemType Directory -Path $DistRoot -Force | Out-Null

# 使用绝对路径传参，避免 PyInstaller 6 在 --specpath 指向子目录时按 spec 目录解析相对路径导致找不到 claude_iso\ui
$UiSrc = Join-Path $ProjectRoot "claude_iso\ui"
$IconSrc = Join-Path $ProjectRoot "assets\claude-iso.ico"
$AssetsSrc = Join-Path $ProjectRoot "assets"
$EntrySrc = Join-Path $ProjectRoot "claude-iso-gui.py"

$ExcludeModules = @(
    "matplotlib", "numpy", "scipy", "pandas", "PIL", "Pillow",
    "tkinter", "_tkinter", "turtle", "unittest", "test", "pydoc_data",
    "torch", "torchvision", "torchaudio", "tensorflow", "keras", "cv2",
    "IPython", "ipykernel", "ipywidgets", "jupyter", "notebook", "nbformat",
    "pytest", "playwright", "selenium", "lxml", "sympy", "sklearn", "skimage",
    "PyQt5", "PyQt6", "wx", "bokeh", "plotly", "seaborn", "statsmodels",
    "boto3", "botocore", "grpc", "sqlalchemy", "django", "flask", "fastapi", "uvicorn"
)

$ArgsList = @(
    "--noconfirm",
    "--clean",
    "--onedir",
    "--noconsole",
    "--name", "ClaudeSafe",
    "--distpath", $DistRoot,
    "--workpath", $WorkPath,
    "--specpath", $WorkPath,
    "--add-data", "$UiSrc;claude_iso\ui"
)
foreach ($mod in $ExcludeModules) {
    $ArgsList += @("--exclude-module", $mod)
}

if (Test-Path $IconSrc) {
    $ArgsList += @("--icon", $IconSrc)
}
if (Test-Path $AssetsSrc) {
    $ArgsList += @("--add-data", "$AssetsSrc;assets")
}

Write-Host "[build] 正在打包 PySide6 + QtWebEngine 客户端..." -ForegroundColor Cyan
python -m PyInstaller @ArgsList $EntrySrc
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$AppOut = Join-Path $DistRoot "ClaudeSafe"
$CfgOut = Join-Path $AppOut "config"
New-Item -ItemType Directory -Path $CfgOut -Force | Out-Null

# 仅打入示例模板，绝不打包本机真实账号配置与密钥
foreach ($tpl in @("config\accounts.example.yaml", "config\secrets.example.env")) {
    if (Test-Path $tpl) { Copy-Item $tpl -Destination $CfgOut -Force }
}

if (Test-Path "bin\mihomo.exe") {
    $BinOut = Join-Path $AppOut "bin"
    New-Item -ItemType Directory -Path $BinOut -Force | Out-Null
    Copy-Item "bin\mihomo.exe" -Destination $BinOut -Force
}

if (Test-Path "README.md") { Copy-Item "README.md" -Destination $AppOut -Force }
if (Test-Path "LICENSE") { Copy-Item "LICENSE" -Destination $AppOut -Force }

$ExePath = Join-Path $AppOut "ClaudeSafe.exe"
if (-not (Test-Path $ExePath)) {
    throw "打包完成但未找到主程序：$ExePath"
}

Write-Host "[build] 便携版打包成功：$AppOut" -ForegroundColor Green
Write-Host "[build] 主程序：$ExePath" -ForegroundColor Green
