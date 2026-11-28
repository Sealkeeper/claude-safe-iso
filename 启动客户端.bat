@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONUTF8=1
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "%~dp0claude-iso-gui.py" %*
) else (
    python "%~dp0claude-iso-gui.py" %*
)
