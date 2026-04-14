@echo off
echo.
echo =========================================
echo   Crypto Chat Launcher - Etape 3.6
echo =========================================
echo.
set SCRIPT_DIR=%~dp0

echo [1/3] Launching Server...
start "Crypto Chat - Server" cmd /k "cd /d "%SCRIPT_DIR%" && java Server"
timeout /t 2 /nobreak >nul

echo [2/3] Launching Client 1...
start "Crypto Chat - Client 1" cmd /k "cd /d "%SCRIPT_DIR%" && java Client client1_private.pem client1_cert.pem ca_cert.pem"
timeout /t 1 /nobreak >nul

echo [3/3] Launching Client 2...
start "Crypto Chat - Client 2" cmd /k "cd /d "%SCRIPT_DIR%" && java Client client2_private.pem client2_cert.pem ca_cert.pem"

echo.
echo Tous les programmes sont lances !
echo.
pause