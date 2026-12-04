@echo off
chcp 65001 > nul
cd /d "%~dp0"

set "ZAPRET_BIN=c:\Users\kiril\Downloads\zapret-discord-youtube-1.10.4 (1)\zapret-discord-youtube-1.10.4\bin"

if not exist "bin" mkdir "bin"
if exist "%ZAPRET_BIN%\tls_clienthello_www_google_com.bin" copy /y "%ZAPRET_BIN%\tls_clienthello_www_google_com.bin" "bin\" > nul
if exist "%ZAPRET_BIN%\quic_initial_www_google_com.bin" copy /y "%ZAPRET_BIN%\quic_initial_www_google_com.bin" "bin\" > nul
if exist "%ZAPRET_BIN%\ACTIVE_DISCORD_UDP.bin" copy /y "%ZAPRET_BIN%\ACTIVE_DISCORD_UDP.bin" "bin\" > nul

echo Проверка и установка PyInstaller...
python -m pip install pyinstaller --quiet

echo Сборка портативного OpenGate.exe...
python -m PyInstaller --noconfirm --clean --onedir --windowed ^
  --name "OpenGate" ^
  --uac-admin ^
  --add-data "ui;ui" ^
  --add-data "lists;lists" ^
  --add-data "config.json;." ^
  --add-data "bin;bin" ^
  --collect-all pydivert ^
  --collect-all webview ^
  --collect-all pythonnet ^
  --collect-all clr_loader ^
  gui.py

echo.
echo Готово! Портативная папка собрана в: "%~dp0dist\OpenGate"
pause
