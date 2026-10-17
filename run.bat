@echo off
REM =====================================================================
REM  CallIPWhats - inicia o script pedindo elevacao de Administrador
REM  (a captura de pacotes exige privilegios de administrador)
REM =====================================================================
cd /d "%~dp0"

REM Verifica se ja esta como Administrador
net session >nul 2>&1
if %errorlevel% NEQ 0 (
    echo Solicitando privilegios de Administrador...
    powershell -Command "Start-Process cmd -ArgumentList '/k cd /d ""%~dp0"" ^&^& python whatsapp_ip_capture.py %*' -Verb RunAs"
    exit /b
)

python whatsapp_ip_capture.py %*
pause
