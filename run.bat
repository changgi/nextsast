@echo off
chcp 65001 >nul 2>&1
REM NextSAST v7.1.0 - API Server

set PYTHON_CMD=python3
where python3 >nul 2>&1
if %errorlevel%==0 goto :start

set PYTHON_CMD=python
where python >nul 2>&1
if %errorlevel%==0 goto :start

set PYTHON_CMD=py

:start
echo NextSAST v7.1.0 API Server starting...
echo.

REM Open browser after 2 seconds (background)
start "" cmd /c "timeout /t 2 >nul && start http://localhost:8080/"

echo Browser will open automatically: http://localhost:8080/
echo Press Ctrl+C to stop
echo.
%PYTHON_CMD% -m uvicorn api.api_server:app --host 0.0.0.0 --port 8080 --reload
