@echo off
chcp 65001 > nul
cd /d "%~dp0"

echo Проверка и установка PyInstaller...
python -m pip install pyinstaller --quiet

echo Сборка портативного OpenGate.exe по OpenGate.spec...
python -m PyInstaller --noconfirm --clean OpenGate.spec

echo.
echo Готово! Портативная папка собрана в: "%~dp0dist\OpenGate"
pause
