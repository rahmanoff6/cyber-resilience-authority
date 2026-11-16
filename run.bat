@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo  ================================================
echo   CyberShield 3.1 - Security Intelligence Workspace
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

 echo [*] Checking Python dependencies...
"venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :error

echo.
echo [*] Checking Ollama service...
"venv\Scripts\python.exe" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:11434/api/tags', timeout=2)" >nul 2>nul
if errorlevel 1 (
    echo [WARNING] Ollama is not responding at 127.0.0.1:11434.
    echo           Start Ollama Desktop, then confirm gemma3:4b is installed.
) else (
    echo [OK] Ollama API is responding.
)

echo.
echo [*] Starting CyberShield at http://127.0.0.1:8000
echo [*] API documentation: http://127.0.0.1:8000/docs
echo.
"venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
if errorlevel 1 goto :error
goto :eof

:error
echo.
echo [ERROR] CyberShield could not start. Review the error above.
pause
exit /b 1
