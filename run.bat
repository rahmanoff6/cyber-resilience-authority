@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo  ================================================
echo   Cyber Resilience Authority 5.0.1 - Security Intelligence Workspace
echo  ================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python 3.10+ was not found on PATH.
    pause
    exit /b 1
)

if not exist "venv\Scripts\python.exe" (
    echo [*] Creating virtual environment...
    python -m venv venv
    if errorlevel 1 goto :error
)

rem Quick start: when nothing changed since the last successful full check, go straight to the
rem server. "run.bat --check" forces the full check (install, optional YARA, preflight).
if /i "%~1"=="--check" goto :full_check
"venv\Scripts\python.exe" scripts\deps_stamp.py check >nul 2>nul
if %errorlevel% equ 0 goto :quick_start

:full_check
echo [*] Installing / checking Python dependencies...
"venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
if %errorlevel% neq 0 goto :error

rem Native web-server accelerators installed by version 4.0.0 (uvicorn[standard]) are not
rem needed and are a common Smart App Control target; remove any that are left over.
"venv\Scripts\python.exe" -m pip uninstall -y -q httptools uvloop watchfiles websockets >nul 2>nul

echo [*] Installing optional YARA support (a failure here is not fatal)...
"venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements-optional.txt >nul 2>nul

echo.
echo [*] Preflight: checking that every library can be loaded...
"venv\Scripts\python.exe" scripts\preflight.py
if %errorlevel% neq 0 goto :preflight_failed
"venv\Scripts\python.exe" scripts\deps_stamp.py write >nul 2>nul
goto :start_server

:quick_start
echo [*] Libraries unchanged since the last full check: install and preflight skipped.
echo     Run "run.bat --check" to repeat the full check.

:start_server
echo.
echo [*] Starting Cyber Resilience Authority at http://127.0.0.1:8000  (local only)
echo [*] API documentation: http://127.0.0.1:8000/docs
echo [*] Press Ctrl+C to stop.
echo.
"venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --http h11 --ws none --loop asyncio
if %errorlevel% neq 0 goto :server_failed
goto :eof

:server_failed
set "EXIT_CODE=%errorlevel%"
rem The next start runs the full check again, which names the library and the reason.
"venv\Scripts\python.exe" scripts\deps_stamp.py clear >nul 2>nul
echo.
echo [ERROR] Cyber Resilience Authority stopped with exit code %EXIT_CODE%. Review the messages above.
echo         The next start runs the full dependency check and preflight again.
pause
exit /b 1

:preflight_failed
echo.
echo [ERROR] Cyber Resilience Authority was not started because a required component failed the preflight check.
echo         The report above names the library and the reason.
pause
exit /b 1

:error
echo.
echo [ERROR] Cyber Resilience Authority stopped with exit code %errorlevel%. Review the messages above.
pause
exit /b 1
