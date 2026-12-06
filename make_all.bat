@echo off
chcp 65001 >nul 2>&1
REM NextSAST v7.1.0 - Full Analysis Pipeline

set PYTHON_CMD=python3
where python3 >nul 2>&1
if %errorlevel%==0 goto :found
set PYTHON_CMD=python
:found

echo ============================================
echo   NextSAST v7.1.0 -- Full Analysis
echo ============================================

echo [1/4] Health Check...
%PYTHON_CMD% scripts\health_check.py
if errorlevel 1 echo [WARN] Health check issues detected

echo [2/4] Ultra Rules Scan...
%PYTHON_CMD% -W ignore -c "import sys; sys.path.insert(0,'.'); from scanner.multilang_scanner import MultiLangScanner; r=MultiLangScanner().scan_directory('.', max_files=50); print('Scan:', r['scanned_files'], 'files,', r['total'], 'findings')"

echo [3/4] PQC Audit (NIST FIPS 203/204/205)...
%PYTHON_CMD% -W ignore -c "import sys; sys.path.insert(0,'.'); from scanner.quantum_safe_auditor import QuantumSafeAuditor; r=QuantumSafeAuditor().scan_directory('.' if not __import__('os').path.exists('src') else 'src'); print('PQC:', r['total'], 'findings, CRITICAL=', r['critical'])"

echo [4/4] Done!
echo.
echo API Server: run.bat
echo Docs: http://localhost:8080/docs
echo.
pause
