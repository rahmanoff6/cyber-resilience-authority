@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo   Cyber Resilience Authority 5.1.0 - public link
echo.
if not exist "venv\Scripts\python.exe" (
    echo [ERROR] Start run.bat once first: it sets everything up and lets you create your account.
    pause
    exit /b 1
)
"venv\Scripts\python.exe" scripts\serve.py public
echo.
pause
