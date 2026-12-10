@echo off
rem 双击运行：只读扫描本机客户端进程里的账号令牌（默认打码）
rem 需要完整令牌时：token.cmd -Raw
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0src\scan-token.ps1" %*
if errorlevel 1 pause
