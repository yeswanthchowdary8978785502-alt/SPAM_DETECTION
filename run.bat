@echo off
title MailShield AI Server
cd /d "%~dp0"
echo ========================================================
echo   Starting MailShield AI Server...
echo ========================================================
"C:\Users\yashwanth\AppData\Local\Python\bin\python.exe" scripts\run_server.py
if errorlevel 1 (
    echo.
    echo Server exited with an error.
    pause
)
