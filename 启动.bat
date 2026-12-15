@echo off
title JYGJ 2.0
cd /d "%~dp0"

if not exist "py\pythonw.exe" (
    echo.
    echo   [ERROR] py\pythonw.exe not found.
    echo   The folder was not copied completely. Copy the WHOLE folder again.
    echo.
    pause
    exit /b 1
)

rem Qt plugin paths (also set inside site-packages\sitecustomize.py)
set "QT_PLUGIN_PATH=%~dp0py\Lib\site-packages\PyQt5\Qt5\plugins"
set "QT_QPA_PLATFORM_PLUGIN_PATH=%~dp0py\Lib\site-packages\PyQt5\Qt5\plugins\platforms"

for %%f in ("%~dp0*.pyw") do (
    start "" "%~dp0py\pythonw.exe" "%%~ff"
)
exit