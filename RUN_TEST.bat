@echo off
chcp 65001 >nul
title PJ-Network - DNS Lab
color 0B
cls
echo ============================================================
echo                 PJ-NETWORK  ^|  DNS LAB
echo ============================================================
echo   Network programming demo - authorized lab use only
echo   Start the receiver on your lab server before testing.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0dns_tunnel_test.ps1"
if errorlevel 1 (
    color 0C
    echo.
    echo [ERROR] The test launcher exited with an error.
    pause
)
