@echo off
rem 干净环境启动：清理外层环境变量注入后委托 launch_web.vbs 静默拉起本地 Web 工作台（0 黑框）
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "PYTHONPATH="
set "PYTHONHOME="
set "PYTHONSTARTUP="
set "NODE_OPTIONS="
if not exist "%ROOT%\runtime" mkdir "%ROOT%\runtime" >nul 2>&1
if not exist "%ROOT%\launch_web.vbs" goto :missing
if not exist "%ROOT%\web_app.py" goto :missing
if not exist "%ROOT%\web_ui.html" goto :missing
start "" wscript.exe //B "%ROOT%\launch_web.vbs"
exit /b 0

:missing
echo [ERROR] Required file not found under %ROOT%
exit /b 1
