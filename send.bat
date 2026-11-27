@echo off
chcp 65001 >nul
echo.
echo   DNS Covert Channel Sender
echo   =========================
echo.
echo   Chon mode:
echo     1. Blatant   (nhanh, de bi bat)
echo     2. Subdomain (stealth, kho bat)
echo.
set /p mode="  Mode (1/2): "

if "%mode%"=="1" set m=blatant
if "%mode%"=="2" set m=subdomain
if "%m%"=="" set m=blatant

echo.
echo   Port:
echo     1. Port 53   (lab/truong)
echo     2. Port 5353 (neu ISP chan port 53)
set /p pc="  Chon (1/2, Enter = 5353): "
if "%pc%"=="1" (set port=53) else (set port=5353)

echo.
echo   Nhap message roi nhan Enter de gui.
echo   Go 'exit' de thoat.
echo.

python "%~dp0client\dns_sender.py" -m %m% -t 157.66.219.8 -k "MyS3cretK3y!2024" --port %port%
pause
