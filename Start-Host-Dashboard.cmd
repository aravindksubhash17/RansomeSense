@echo off
setlocal
title Sentinel host dashboard
cd /d "%~dp0"

if not exist "%~dp0.venv\Scripts\python.exe" (
    echo The project's Python environment is missing.
    echo Run this launcher from the original ransomware-monitor folder.
    pause
    exit /b 1
)
if not exist "%~dp0runtime\server\server.secret" (
    echo The saved server credentials are missing from this project.
    echo Return to the original project folder that contains runtime\server.
    pause
    exit /b 1
)

echo Starting the Sentinel dashboard on your Windows host.
echo Credential folder: %~dp0runtime\server
echo Dashboard: http://192.168.56.1:8765/
echo Keep this window open. Press Ctrl+C here to stop the server.
echo If another Sentinel server is running, stop it before using this launcher.
echo.
"%~dp0.venv\Scripts\python.exe" -m monitor.server.cli serve --directory "%~dp0runtime\server" --host 192.168.56.1 --port 8765 --allow-isolated-http
if errorlevel 1 (
    echo.
    echo The server could not start. Read the error above.
    echo If port 8765 is already in use, stop the existing Sentinel server first.
    pause
    exit /b 1
)
exit /b 0
