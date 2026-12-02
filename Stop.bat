@echo off
setlocal
set "ROOT=%~dp0"
cd /d "%ROOT%"
"%ROOT%.venv\Scripts\python.exe" -m shieldguard.launcher stop
echo Monitoring is off. Ollama Desktop returns to its normal local server.
pause
