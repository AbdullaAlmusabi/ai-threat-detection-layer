@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
cd /d "%ROOT%"
title ShieldGuard - setup and start

echo ============================================================
echo  ShieldGuard: one-click setup and start
echo  First run downloads Python, Ollama, packages and models.
echo  Later runs start in seconds.
echo ============================================================
echo.

rem ---------------------------------------------------------------- Python 3.11
call :find_python
if not defined PY311 (
    echo [1/5] Python 3.11 not found. Installing it with winget...
    call :require_winget || goto failed
    winget install -e --id Python.Python.3.11 --scope user --silent --accept-package-agreements --accept-source-agreements
    call :find_python
)
if not defined PY311 goto python_missing
echo [1/5] Python 3.11 found.

rem ---------------------------------------------------------------- Ollama
call :find_ollama
if not defined OLLAMA_EXE (
    echo [2/5] Ollama not found. Installing it with winget...
    call :require_winget || goto failed
    winget install -e --id Ollama.Ollama --silent --accept-package-agreements --accept-source-agreements
    call :find_ollama
)
if not defined OLLAMA_EXE goto ollama_missing
echo [2/5] Ollama found.

rem ---------------------------------------------------------------- project environment
set "PYTHON=%ROOT%.venv\Scripts\python.exe"
if exist "%PYTHON%" (
    "%PYTHON%" -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 11) else 1)" >nul 2>nul
    if errorlevel 1 (
        echo The existing .venv is not Python 3.11; recreating it...
        rmdir /s /q ".venv"
    )
)
if not exist "%PYTHON%" (
    echo [3/5] Creating the project environment...
    %PY311% -m venv .venv
    if errorlevel 1 goto venv_failed
)

rem Reinstall packages only when requirements.txt or pyproject.toml changed.
"%PYTHON%" -c "import hashlib,pathlib,sys; h=hashlib.sha256(b''.join(pathlib.Path(p).read_bytes() for p in ('requirements.txt','pyproject.toml'))).hexdigest(); s=pathlib.Path('.venv/.shieldguard-installed'); sys.exit(0 if s.exists() and s.read_text()==h else 1)" >nul 2>nul
if errorlevel 1 (
    echo [3/5] Installing packages. The first run takes several minutes...
    "%PYTHON%" -m pip install --upgrade pip -q
    "%PYTHON%" -m pip install -q -r requirements.txt
    if errorlevel 1 goto install_failed
    "%PYTHON%" -m pip install -q -e .
    if errorlevel 1 goto install_failed
    "%PYTHON%" -c "import hashlib,pathlib; h=hashlib.sha256(b''.join(pathlib.Path(p).read_bytes() for p in ('requirements.txt','pyproject.toml'))).hexdigest(); pathlib.Path('.venv/.shieldguard-installed').write_text(h)"
) else (
    echo [3/5] Packages are up to date.
)

rem ---------------------------------------------------------------- start everything
echo [4/5] Starting the model server, security gateway and SOC dashboard...
echo       Missing models are downloaded automatically on the first run.
"%PYTHON%" -m shieldguard.launcher start
if errorlevel 1 goto launch_failed

echo.
echo [5/5] Done. Chat in Ollama Desktop as usual; watch it live at http://127.0.0.1:8501
echo       Use Stop.bat to turn monitoring off.
pause
exit /b 0

rem ================================================================ helpers
:find_python
set "PY311="
where py >nul 2>nul && py -3.11 -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 11) else 1)" >nul 2>nul && set "PY311=py -3.11"
if not defined PY311 if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY311="%LOCALAPPDATA%\Programs\Python\Python311\python.exe""
if not defined PY311 if exist "%ProgramFiles%\Python311\python.exe" set "PY311="%ProgramFiles%\Python311\python.exe""
exit /b 0

:find_ollama
set "OLLAMA_EXE="
for /f "delims=" %%O in ('where ollama 2^>nul') do if not defined OLLAMA_EXE set "OLLAMA_EXE=%%O"
if not defined OLLAMA_EXE if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" set "OLLAMA_EXE=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
exit /b 0

:require_winget
where winget >nul 2>nul
if errorlevel 1 (
    echo winget is not available on this PC. Update "App Installer" from the Microsoft Store,
    echo or install Python 3.11 and Ollama manually, then run Start.bat again.
    exit /b 1
)
exit /b 0

rem ================================================================ errors
:python_missing
echo Python 3.11 could not be installed automatically. Install it from https://www.python.org/downloads/ and run Start.bat again.
goto failed

:ollama_missing
echo Ollama could not be installed automatically. Install it from https://ollama.com/download and run Start.bat again.
goto failed

:venv_failed
echo Could not create the Python 3.11 project environment.
goto failed

:install_failed
echo Packages could not be installed. Check the internet connection and run Start.bat again.
goto failed

:launch_failed
echo The monitored stack could not start. See the messages above and var\logs.
goto failed

:failed
pause
exit /b 1
