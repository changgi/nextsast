@echo off
chcp 65001 >nul 2>&1
REM NextSAST v7.1.0 Windows Installer

title NextSAST v7.1.0 Installer
echo.
echo ============================================
echo   NextSAST v7.1.0 -- Windows Setup
echo ============================================
echo.

REM Detect Python
set PYTHON_CMD=
where python3 >nul 2>&1
if %errorlevel%==0 (
    set PYTHON_CMD=python3
    goto :found_python
)
where python >nul 2>&1
if %errorlevel%==0 (
    set PYTHON_CMD=python
    goto :found_python
)
where py >nul 2>&1
if %errorlevel%==0 (
    set PYTHON_CMD=py
    goto :found_python
)
echo [ERROR] Python 3.9+ required: https://python.org
pause & exit /b 1

:found_python
echo [OK] Python command: %PYTHON_CMD%
%PYTHON_CMD% --version
echo.

echo [INFO] Upgrading pip...
%PYTHON_CMD% -m pip install --upgrade pip
echo.

echo ============================================
echo   Installing packages (verbose)...
echo ============================================
echo.
%PYTHON_CMD% -m pip install -r requirements.txt --no-warn-script-location
if errorlevel 1 (
    echo.
    echo [WARN] Some packages failed. Trying core packages only...
    echo.
    %PYTHON_CMD% -m pip install fastapi uvicorn pydantic cryptography pyyaml defusedxml tqdm
)
echo.

echo [INFO] Creating directories...
if not exist "forensic_data" mkdir forensic_data
if not exist "output" mkdir output
if not exist "logs" mkdir logs
echo [OK] Directories created.
echo.

echo [INFO] Creating .env file...
if not exist ".env" (
    echo # NextSAST v7.1.0 Environment Variables > .env
    echo VT_API_KEY= >> .env
    echo ANTHROPIC_API_KEY= >> .env
    echo SLACK_WEBHOOK= >> .env
    echo GITHUB_TOKEN= >> .env
    echo [OK] .env created
) else (
    echo [OK] .env already exists
)
echo.

echo [INFO] Module check...
%PYTHON_CMD% -c "import sys; sys.path.insert(0,'.'); from rules.world_class import ALL_ULTRA_RULES; from agents.orchestrator import AGENT_CATALOG; print('  [OK] Ultra Rules:', len(ALL_ULTRA_RULES)); print('  [OK] AI Agents:', len(AGENT_CATALOG))"
if errorlevel 1 (
    echo [ERROR] Module import failed - check errors above
    pause & exit /b 1
)

echo.
echo ============================================
echo   NextSAST v7.1.0 Setup Complete!
echo ============================================
echo.
echo   %PYTHON_CMD% main.py serve         - Start API Server
echo   python scripts\health_check.py    - Health Check
echo   run.bat                            - Quick Start
echo.
pause
