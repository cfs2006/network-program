@echo off
chcp 65001 >nul
powershell -ExecutionPolicy Bypass -File "%~dp0dns_tunnel_test.ps1"
pause
